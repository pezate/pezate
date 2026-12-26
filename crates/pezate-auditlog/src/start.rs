// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Opening a daemon's audit log together with its genesis file, and
//! creating both on the first start.
//!
//! The collector, the fetcher, the notifier and the planner keep no state
//! file for their audit log; the log and the genesis file (one line
//! `sha256:<64 hex>`, the first line's `prev`) are their state. At start:
//!
//! - neither the genesis file nor the log exists: the first start. A new
//!   genesis value ([`crate::new_genesis`]) is written to the genesis file
//!   ([`create_genesis`]), the empty log is created with it, and the
//!   caller logs [`GENESIS_CREATED`] (with [`genesis_created_data`]) as
//!   the log's first line before anything else;
//! - both exist: the log is opened and verified against the genesis;
//! - only the genesis exists, or the log is empty: refused, `log_missing`.
//!   A deleted log must never start a new chain silently;
//! - only the log exists: refused, `genesis_missing`.
//!
//! A crash between writing the genesis and creating the log (or its first
//! line) leaves the genesis alone, which is refused like a deleted log;
//! the administrator looks and removes it by hand ([`LOG_MISSING_HINT`]).
//! Package removal never deletes either file, so a reinstall continues the
//! same chain.
//!
//! # Creating the genesis file
//!
//! - the directory holding it is opened without following any link
//!   ([`pezate_safe_open::openat2`] with `RESOLVE_NO_SYMLINKS`, from `/`
//!   for an absolute path or from the working directory otherwise; every
//!   component must be a plain name) and checked on the descriptor: a
//!   directory, owned by the log's owner, not writable by group or others;
//! - the value goes to `.<name>.tmp` in that directory, created with
//!   `O_CREAT | O_EXCL | O_NOFOLLOW` and mode [`AUDIT_FILE_MODE`] (set
//!   again with `fchmod`, whatever the umask), then flushed;
//! - it is published with `linkat`, which never replaces an existing name
//!   (a file, a directory or a symlink, dangling or not, is `EEXIST`), the
//!   temporary name is removed and the directory is synced. A reader sees
//!   no genesis or the whole one, never a part.
//!
//! A `.<name>.tmp` left by a crashed start is removed first: the daemon is
//! the only writer of its directory.

use std::io::{ErrorKind, Write};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;
use serde_json::{json, Value};

use crate::Log;

/// The event of the first line of a log whose genesis this start created.
/// The same name in every daemon's audit log.
pub const GENESIS_CREATED: &str = "audit_genesis_created";

/// Mode of the genesis file and the audit log: the daemon's alone. The
/// log's mode comes from [`Log::open`], which creates it with 0600.
pub const AUDIT_FILE_MODE: u32 = 0o600;

/// Shown with `log_missing`. A start that stopped between writing the
/// genesis and the log's first line leaves this state; so does a deleted
/// log. Only the first may be repaired by removing the genesis.
pub const LOG_MISSING_HINT: &str = "This usually means a first start stopped half way. \
Check that the audit log was really never written (it is not in a backup or \
elsewhere) before removing the genesis file; removing it while a log existed \
hides that the log was deleted.";

/// A refusal at start, with a stable code and a short explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartError {
    /// Stable code: `log_missing`, `genesis_missing`, `genesis_invalid`,
    /// `genesis_dir_unsafe`, `genesis_write_failed`, `random_failed`,
    /// `stat_failed`, or `log_invalid`.
    pub code: &'static str,
    /// What was refused, for the operator.
    pub detail: String,
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.detail)
    }
}

fn err(code: &'static str, detail: impl Into<String>) -> StartError {
    StartError {
        code,
        detail: detail.into(),
    }
}

/// The opened log, and the genesis value when this start created it.
#[derive(Debug)]
pub struct Opened {
    /// The audit log, verified against its genesis.
    pub log: Log,
    /// `Some(genesis)` on the first start: log [`GENESIS_CREATED`] with
    /// [`genesis_created_data`] as the first line, before any other.
    pub created: Option<String>,
}

/// The `data` of the [`GENESIS_CREATED`] line: `{"genesis": <value>}`.
pub fn genesis_created_data(genesis: &str) -> Value {
    json!({ "genesis": genesis })
}

fn exists(path: &Path) -> Result<bool, StartError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(err(
            "stat_failed",
            format!("cannot stat {}", path.display()),
        )),
    }
}

/// Read a genesis file ([`crate::read_genesis`]), refusing with
/// `genesis_invalid`.
pub fn read_genesis_file(path: &Path) -> Result<String, StartError> {
    crate::read_genesis(path)
        .map_err(|e| err("genesis_invalid", format!("{e}: {}", path.display())))
}

fn is_plain(c: &[u8]) -> bool {
    !c.is_empty()
        && c != b"."
        && c != b".."
        && c.len() <= 255
        && c.iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

const NO_LINKS: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);

/// Open `dir` without following links, and check that it is a directory
/// owned by `owner` and not writable by group or others. Every error is
/// `genesis_dir_unsafe` with a short reason.
fn open_dir(dir: &Path, owner: u32) -> Result<OwnedFd, StartError> {
    let unsafe_dir = |why: &str| err("genesis_dir_unsafe", format!("{why}: {}", dir.display()));
    let bytes = dir.as_os_str().as_bytes();
    let (start, rest) = match bytes.strip_prefix(b"/") {
        Some(r) => ("/", r),
        None => (".", bytes),
    };
    let rest = rest.strip_suffix(b"/").unwrap_or(rest);
    let rest: &[u8] = if rest.is_empty() { b"." } else { rest };
    if rest != b"." && !rest.split(|b| *b == b'/').all(is_plain) {
        return Err(unsafe_dir("not a plain path"));
    }
    let base = rfs::open(
        start,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| unsafe_dir("cannot open"))?;
    let fd = pezate_safe_open::openat2(
        &base,
        std::ffi::OsStr::from_bytes(rest),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| match e {
        Errno::LOOP | Errno::XDEV => unsafe_dir("a link in the path"),
        Errno::NOTDIR => unsafe_dir("not a directory"),
        _ => unsafe_dir("cannot open"),
    })?;
    let st = rfs::fstat(&fd).map_err(|_| unsafe_dir("cannot stat"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err(unsafe_dir("not a directory"));
    }
    if st.st_uid != owner {
        return Err(unsafe_dir("wrong owner"));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(unsafe_dir("writable by group or others"));
    }
    Ok(fd)
}

/// Write a new genesis value to `path`, never replacing an existing name,
/// in a directory owned by `owner` (see "Creating the genesis file" in
/// the module documentation). Returns the value.
pub fn create_genesis(path: &Path, owner: u32) -> Result<String, StartError> {
    let failed = |c: &str| err("genesis_write_failed", format!("{c}: {}", path.display()));
    let name = path
        .file_name()
        .map(|n| n.as_bytes())
        .filter(|n| is_plain(n) && !n.starts_with(b"."))
        .ok_or_else(|| failed("bad_name"))?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dirfd = open_dir(dir, owner)?;
    let genesis =
        crate::new_genesis().map_err(|_| err("random_failed", "cannot read /dev/urandom"))?;
    let mut tmp = Vec::with_capacity(name.len() + 5);
    tmp.push(b'.');
    tmp.extend_from_slice(name);
    tmp.extend_from_slice(b".tmp");
    let tmp = std::ffi::OsStr::from_bytes(&tmp);
    let name = std::ffi::OsStr::from_bytes(name);
    match rfs::unlinkat(&dirfd, tmp, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => {}
        Err(_) => return Err(failed("tmp_failed")),
    }
    let fd = rfs::openat(
        &dirfd,
        tmp,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(AUDIT_FILE_MODE),
    )
    .map_err(|_| failed("tmp_failed"))?;
    let written = rfs::fchmod(&fd, Mode::from_raw_mode(AUDIT_FILE_MODE))
        .map_err(std::io::Error::from)
        .and_then(|()| {
            let mut f = std::fs::File::from(fd);
            f.write_all(format!("{genesis}\n").as_bytes())
                .and_then(|()| f.sync_all())
        });
    if written.is_err() {
        let _ = rfs::unlinkat(&dirfd, tmp, AtFlags::empty());
        return Err(failed("write_failed"));
    }
    let linked = rfs::linkat(&dirfd, tmp, &dirfd, name, AtFlags::empty());
    let _ = rfs::unlinkat(&dirfd, tmp, AtFlags::empty());
    match linked {
        Ok(()) => {}
        Err(Errno::EXIST) => return Err(failed("exists")),
        Err(_) => return Err(failed("link_failed")),
    }
    rfs::fsync(&dirfd).map_err(|_| failed("sync_dir_failed"))?;
    Ok(genesis)
}

/// Open the audit log at `log_path` with the genesis at `genesis_path`,
/// creating both on the first start (see the module documentation).
/// `owner` is the uid the log, and on the first start the genesis
/// file's directory, must belong to.
pub fn open(genesis_path: &Path, log_path: &Path, owner: u32) -> Result<Opened, StartError> {
    let have_genesis = exists(genesis_path)?;
    let have_log = exists(log_path)?;
    let (genesis, created) = match (have_genesis, have_log) {
        (false, false) => (create_genesis(genesis_path, owner)?, true),
        (true, true) => (read_genesis_file(genesis_path)?, false),
        (true, false) => {
            return Err(err(
                "log_missing",
                format!(
                    "{} exists but {} does not; refusing to start a new chain. {LOG_MISSING_HINT}",
                    genesis_path.display(),
                    log_path.display()
                ),
            ))
        }
        (false, true) => {
            return Err(err(
                "genesis_missing",
                format!(
                    "{} exists but {} does not",
                    log_path.display(),
                    genesis_path.display()
                ),
            ))
        }
    };
    let log = Log::open(log_path, &genesis, owner)
        .map_err(|e| err("log_invalid", format!("{}: {e}", log_path.display())))?;
    if !created && log.is_empty() {
        // An empty log is never left by a start that created it (the
        // first line follows at once), so treat it as a cut log.
        return Err(err(
            "log_missing",
            format!("{} is empty. {LOG_MISSING_HINT}", log_path.display()),
        ));
    }
    Ok(Opened {
        log,
        created: created.then_some(genesis),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!(
            "pezate-auditlog-start-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        Dir(d)
    }

    fn uid() -> u32 {
        fs::metadata("/proc/self").unwrap().uid()
    }

    const TS: &str = "2026-11-24T00:00:00Z";

    #[test]
    fn first_start_creates_both_then_reuses_them() {
        let d = tmp("first");
        let (g, l) = (d.0.join("audit.genesis"), d.0.join("audit.jsonl"));
        let mut o = open(&g, &l, uid()).unwrap();
        let created = o.created.clone().unwrap();
        assert!(crate::read_genesis(&g).unwrap() == created);
        assert_eq!(fs::metadata(&g).unwrap().mode() & 0o777, AUDIT_FILE_MODE);
        assert_eq!(fs::metadata(&l).unwrap().mode() & 0o777, AUDIT_FILE_MODE);
        assert!(!d.0.join(".audit.genesis.tmp").exists());
        o.log
            .append(TS, GENESIS_CREATED, genesis_created_data(&created))
            .unwrap();
        drop(o);
        let o2 = open(&g, &l, uid()).unwrap();
        assert_eq!(o2.created, None);
        assert_eq!(o2.log.next_seq(), 1);
        assert_eq!(crate::read_genesis(&g).unwrap(), created);
    }

    #[test]
    fn one_without_the_other_is_refused() {
        let d = tmp("alone");
        let (g, l) = (d.0.join("audit.genesis"), d.0.join("audit.jsonl"));
        let mut o = open(&g, &l, uid()).unwrap();
        let created = o.created.clone().unwrap();
        o.log
            .append(TS, GENESIS_CREATED, genesis_created_data(&created))
            .unwrap();
        drop(o);
        // Genesis only.
        let saved = fs::read(&l).unwrap();
        fs::remove_file(&l).unwrap();
        assert_eq!(open(&g, &l, uid()).unwrap_err().code, "log_missing");
        assert!(!l.exists(), "no new log");
        // An empty log is a cut log.
        fs::write(&l, b"").unwrap();
        fs::set_permissions(&l, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(open(&g, &l, uid()).unwrap_err().code, "log_missing");
        // Log only.
        fs::write(&l, &saved).unwrap();
        fs::remove_file(&g).unwrap();
        assert_eq!(open(&g, &l, uid()).unwrap_err().code, "genesis_missing");
        assert!(!g.exists(), "no new genesis");
    }

    #[test]
    fn a_second_creation_is_refused() {
        let d = tmp("twice");
        let g = d.0.join("audit.genesis");
        assert!(create_genesis(&g, uid()).is_ok());
        assert_eq!(
            create_genesis(&g, uid()).unwrap_err().detail,
            format!("exists: {}", g.display())
        );
    }

    #[test]
    fn creation_refuses_an_unsafe_directory_or_name() {
        let d = tmp("unsafe");
        let me = uid();
        // Wrong owner.
        let e = create_genesis(&d.0.join("audit.genesis"), me.wrapping_add(1)).unwrap_err();
        assert_eq!(e.code, "genesis_dir_unsafe");
        assert!(e.detail.starts_with("wrong owner"), "{}", e.detail);
        // Writable by group.
        fs::set_permissions(&d.0, fs::Permissions::from_mode(0o775)).unwrap();
        let e = create_genesis(&d.0.join("audit.genesis"), me).unwrap_err();
        assert!(e.detail.starts_with("writable by group"), "{}", e.detail);
        fs::set_permissions(&d.0, fs::Permissions::from_mode(0o755)).unwrap();
        // A link in the directory path.
        fs::create_dir(d.0.join("real")).unwrap();
        std::os::unix::fs::symlink(d.0.join("real"), d.0.join("link")).unwrap();
        let e = create_genesis(&d.0.join("link/audit.genesis"), me).unwrap_err();
        assert_eq!(e.code, "genesis_dir_unsafe");
        assert!(e.detail.starts_with("a link in the path"), "{}", e.detail);
        assert!(!d.0.join("real/audit.genesis").exists());
        // Not a plain path.
        let e = create_genesis(&d.0.join("real/../audit.genesis"), me).unwrap_err();
        assert!(e.detail.starts_with("not a plain path"), "{}", e.detail);
        // Bad names.
        for n in [".hidden", "a b"] {
            let e = create_genesis(&d.0.join(n), me).unwrap_err();
            assert_eq!(e.code, "genesis_write_failed");
        }
        assert_eq!(fs::read_dir(&d.0).unwrap().count(), 2, "only real and link");
    }

    #[test]
    fn creation_never_replaces_or_follows_a_name() {
        let d = tmp("names");
        let me = uid();
        let g = d.0.join("audit.genesis");
        let target = d.0.join("target");
        // A dangling symlink at the name is not followed or replaced.
        std::os::unix::fs::symlink(&target, &g).unwrap();
        let e = create_genesis(&g, me).unwrap_err();
        assert_eq!(e.code, "genesis_write_failed");
        assert!(!target.exists());
        assert!(fs::symlink_metadata(&g).unwrap().file_type().is_symlink());
        fs::remove_file(&g).unwrap();
        // A stale temporary file, or a symlink there, is removed, not followed.
        let tmpname = d.0.join(".audit.genesis.tmp");
        std::os::unix::fs::symlink(&target, &tmpname).unwrap();
        let v = create_genesis(&g, me).unwrap();
        assert!(!target.exists());
        assert!(!tmpname.exists());
        assert_eq!(crate::read_genesis(&g).unwrap(), v);
        // And through open: the symlink at the genesis name is "exists".
        fs::remove_file(&g).unwrap();
        std::os::unix::fs::symlink(&target, &g).unwrap();
        let l = d.0.join("audit.jsonl");
        // A symlink exists, so this is "genesis only".
        assert_eq!(open(&g, &l, me).unwrap_err().code, "log_missing");
    }

    #[test]
    fn created_data_is_the_genesis() {
        assert_eq!(
            genesis_created_data("sha256:x"),
            json!({"genesis": "sha256:x"})
        );
        assert_eq!(GENESIS_CREATED, "audit_genesis_created");
    }
}

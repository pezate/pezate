// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Where the AI key file is placed (feature `secret-files`), for
//! `pezate-config-apply` and `pezate status`.
//!
//! Root puts the model endpoint's key in `/etc/pezate/ai.d/api-key`
//! ([`AI_KEY_DIR`], [`AI_KEY_FILE`]); systemd hands a copy to the planner
//! (`LoadCredential=`). [`check`] says whether the file is there and has
//! the expected owner and mode. It never opens the file and never uses
//! its size: only `fstat` of the directory and `fstatat` of the file with
//! `AT_SYMLINK_NOFOLLOW`.
//!
//! - `base` (standing for `/etc/pezate`) is opened from `/` with
//!   `openat2` and `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, and must
//!   belong to `owner` and not be writable by group or others; otherwise
//!   the answer is [`KeyFile::Unknown`] with the code;
//! - the directory [`AI_KEY_DIR`] below it is opened the same way with
//!   `RESOLVE_BENEATH` as well. Missing: [`KeyFile::NotPlaced`]. A link,
//!   not a directory, not `owner:group`, or a mode other than exactly
//!   0700: [`KeyFile::BadMode`];
//! - the file [`AI_KEY_FILE`] in it, not followed if a link. Missing:
//!   [`KeyFile::NotPlaced`]. A link, not a regular file, not
//!   `owner:group`, or a mode other than exactly 0600 or 0400
//!   ([`AI_KEY_FILE_MODES`]; so also 0000, 0200 or 0700):
//!   [`KeyFile::BadMode`]. A FIFO or device in its place is only
//!   `fstatat`ed, never opened, so it cannot block;
//! - a user who may not search the directory (anyone but root, as it is
//!   0700) gets [`KeyFile::Unknown`] with `permission`.

use std::os::fd::OwnedFd;

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use crate::secret_file::{check_dir, from_errno, is_name, BELOW, NO_LINKS};

/// The key's directory below `/etc/pezate`.
pub const AI_KEY_DIR: &str = "ai.d";
/// The key's file in [`AI_KEY_DIR`].
pub const AI_KEY_FILE: &str = "api-key";
/// The whole path, in production.
pub const AI_KEY_PATH: &str = "/etc/pezate/ai.d/api-key";
/// The only mode [`AI_KEY_DIR`] may have.
pub const AI_KEY_DIR_MODE: u32 = 0o700;
/// The only modes [`AI_KEY_FILE`] may have.
pub const AI_KEY_FILE_MODES: [u32; 2] = [0o600, 0o400];

/// What [`check`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFile {
    /// A regular file of `owner:group`, mode 0600 or 0400.
    Placed,
    /// No directory, or no file in it.
    NotPlaced,
    /// The file or the directory has the wrong type, owner, group or mode.
    BadMode,
    /// It could not be told; the code (for example `permission`).
    Unknown(&'static str),
}

/// Whether the AI key file below `base` is placed and how (see the module
/// documentation). `owner` and `group` are 0 in production.
pub fn check(base: &str, owner: u32, group: u32) -> KeyFile {
    match check_inner(base, owner, group) {
        Ok(k) | Err(k) => k,
    }
}

fn check_inner(base: &str, owner: u32, group: u32) -> Result<KeyFile, KeyFile> {
    let unknown = KeyFile::Unknown;
    let base_rel = base.strip_prefix('/').ok_or(unknown("bad_path"))?;
    let base_rel = base_rel.strip_suffix('/').unwrap_or(base_rel);
    if !base_rel.is_empty() && !base_rel.split('/').all(is_name) {
        return Err(unknown("bad_path"));
    }
    let root = rfs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| unknown(from_errno(e)))?;
    let base_fd: OwnedFd = pezate_safe_open::openat2(
        &root,
        if base_rel.is_empty() { "." } else { base_rel },
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(|e| unknown(from_errno(e)))?;
    check_dir(
        &rfs::fstat(&base_fd).map_err(|e| unknown(from_errno(e)))?,
        owner,
    )
    .map_err(unknown)?;
    // O_DIRECTORY without O_NOFOLLOW: RESOLVE_NO_SYMLINKS refuses a link
    // as ELOOP.
    let dir = match pezate_safe_open::openat2(
        &base_fd,
        AI_KEY_DIR,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        BELOW,
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(KeyFile::NotPlaced),
        Err(Errno::LOOP | Errno::XDEV | Errno::NOTDIR) => return Ok(KeyFile::BadMode),
        Err(e) => return Err(unknown(from_errno(e))),
    };
    let st = rfs::fstat(&dir).map_err(|e| unknown(from_errno(e)))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory
        || st.st_uid != owner
        || st.st_gid != group
        || st.st_mode & 0o7777 != AI_KEY_DIR_MODE
    {
        return Ok(KeyFile::BadMode);
    }
    let st = match rfs::statat(&dir, AI_KEY_FILE, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(KeyFile::NotPlaced),
        Err(e) => return Err(unknown(from_errno(e))),
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != owner
        || st.st_gid != group
        || !AI_KEY_FILE_MODES.contains(&(st.st_mode & 0o7777))
    {
        return Ok(KeyFile::BadMode);
    }
    Ok(KeyFile::Placed)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);

    struct Env {
        base: PathBuf,
        uid: u32,
        gid: u32,
    }

    impl Drop for Env {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(
                self.base.join(AI_KEY_DIR),
                std::fs::Permissions::from_mode(0o700),
            );
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `base` stands for /etc/pezate, with ai.d 0700 and, if `key`, a
    /// synthetic key file 0600, all of the test's own uid and gid.
    fn env(key: bool) -> Env {
        let base = std::env::temp_dir().join(format!(
            "pezate-aikey-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join(AI_KEY_DIR)).unwrap();
        chmod(&base, 0o755);
        chmod(&base.join(AI_KEY_DIR), 0o700);
        if key {
            let p = base.join(AI_KEY_DIR).join(AI_KEY_FILE);
            std::fs::write(&p, "synthetic-test-value").unwrap();
            chmod(&p, 0o600);
        }
        let m = std::fs::metadata("/proc/self").unwrap();
        Env {
            base,
            uid: m.uid(),
            gid: m.gid(),
        }
    }

    impl Env {
        fn check(&self) -> KeyFile {
            check(self.base.to_str().unwrap(), self.uid, self.gid)
        }
        fn key(&self) -> PathBuf {
            self.base.join(AI_KEY_DIR).join(AI_KEY_FILE)
        }
    }

    #[test]
    fn a_placed_key_0600_or_0400_is_fine() {
        let e = env(true);
        assert_eq!(e.check(), KeyFile::Placed);
        chmod(&e.key(), 0o400);
        assert_eq!(e.check(), KeyFile::Placed);
    }

    #[test]
    fn no_file_or_no_directory_is_not_placed() {
        let e = env(false);
        assert_eq!(e.check(), KeyFile::NotPlaced);
        std::fs::remove_dir(e.base.join(AI_KEY_DIR)).unwrap();
        assert_eq!(e.check(), KeyFile::NotPlaced);
    }

    #[test]
    fn any_mode_but_0600_or_0400_is_a_bad_mode() {
        let e = env(true);
        for mode in [
            0o640, 0o604, 0o644, 0o610, 0o601, 0o4600, 0o2600, 0o1600, 0o200, 0o000, 0o700, 0o500,
            0o100, 0o300, 0o4400,
        ] {
            chmod(&e.key(), mode);
            assert_eq!(e.check(), KeyFile::BadMode, "{mode:o}");
        }
        for mode in AI_KEY_FILE_MODES {
            chmod(&e.key(), mode);
            assert_eq!(e.check(), KeyFile::Placed, "{mode:o}");
        }
    }

    /// [`check`] with a deadline: a check that opened a FIFO would block
    /// there (no writer), and is then a failure, not a hang.
    fn check_within(e: &Env, limit: std::time::Duration) -> KeyFile {
        let (base, uid, gid) = (e.base.to_str().unwrap().to_string(), e.uid, e.gid);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(check(&base, uid, gid));
        });
        rx.recv_timeout(limit)
            .expect("the check blocked: the key file was opened")
    }

    /// The file is never opened. A FIFO in its place would block an open
    /// for reading; a file of mode 0000 would make an open fail for
    /// anyone but root (and a check that opened it would then answer
    /// `Unknown`): both are told as a bad mode, at once.
    #[test]
    fn a_fifo_or_an_unreadable_file_is_told_without_opening_it() {
        let e = env(true);
        chmod(&e.key(), 0o000);
        assert_eq!(
            check_within(&e, std::time::Duration::from_secs(5)),
            KeyFile::BadMode
        );
        std::fs::remove_file(e.key()).unwrap();
        let dir = rfs::open(
            e.base.join(AI_KEY_DIR).as_path(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap();
        rfs::mknodat(
            &dir,
            AI_KEY_FILE,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let st = rfs::statat(&dir, AI_KEY_FILE, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        assert_eq!(FileType::from_raw_mode(st.st_mode), FileType::Fifo);
        assert_eq!(
            check_within(&e, std::time::Duration::from_secs(5)),
            KeyFile::BadMode
        );
    }

    #[test]
    fn the_directory_must_be_exactly_0700() {
        let e = env(true);
        for mode in [0o750, 0o755, 0o711, 0o701, 0o1700] {
            chmod(&e.base.join(AI_KEY_DIR), mode);
            assert_eq!(e.check(), KeyFile::BadMode, "{mode:o}");
        }
    }

    #[test]
    fn another_owner_or_group_is_a_bad_mode() {
        let e = env(true);
        let base = e.base.to_str().unwrap();
        assert_eq!(check(base, e.uid, e.gid.wrapping_add(1)), KeyFile::BadMode);
        // Another owner: base itself is then refused first (unknown).
        assert!(matches!(
            check(base, e.uid.wrapping_add(1), e.gid),
            KeyFile::Unknown("wrong_owner")
        ));
    }

    #[test]
    fn links_and_other_types_are_bad_modes_and_never_followed() {
        let e = env(false);
        let target = e.base.join("elsewhere");
        std::fs::write(&target, "x").unwrap();
        chmod(&target, 0o600);
        symlink(&target, e.key()).unwrap();
        assert_eq!(e.check(), KeyFile::BadMode);
        std::fs::remove_file(e.key()).unwrap();
        std::fs::create_dir(e.key()).unwrap();
        chmod(&e.key(), 0o700);
        assert_eq!(e.check(), KeyFile::BadMode);
        std::fs::remove_dir(e.key()).unwrap();
        // The directory as a link.
        let real = e.base.join("real.d");
        std::fs::rename(e.base.join(AI_KEY_DIR), &real).unwrap();
        symlink(&real, e.base.join(AI_KEY_DIR)).unwrap();
        assert_eq!(e.check(), KeyFile::BadMode);
        std::fs::remove_file(e.base.join(AI_KEY_DIR)).unwrap();
        // A plain file in place of the directory.
        std::fs::write(e.base.join(AI_KEY_DIR), "x").unwrap();
        assert_eq!(e.check(), KeyFile::BadMode);
        std::fs::remove_file(e.base.join(AI_KEY_DIR)).unwrap();
        std::fs::create_dir(e.base.join(AI_KEY_DIR)).unwrap();
    }

    #[test]
    fn a_bad_base_is_unknown() {
        assert_eq!(check("relative", 0, 0), KeyFile::Unknown("bad_path"));
        assert_eq!(check("/a/../b", 0, 0), KeyFile::Unknown("bad_path"));
        let e = env(true);
        chmod(&e.base, 0o775);
        assert_eq!(e.check(), KeyFile::Unknown("writable_by_others"));
        chmod(&e.base, 0o755);
    }

    #[test]
    fn the_production_path_is_the_parts() {
        assert_eq!(
            AI_KEY_PATH,
            format!("{}/{AI_KEY_DIR}/{AI_KEY_FILE}", crate::secret_file::BASE)
        );
    }
}

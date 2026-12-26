// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's state file, written so that a crash or power loss leaves
//! either the old state or the new one, never a mix.
//!
//! Each save writes a new temporary file in the same directory, syncs it,
//! renames it over the state file, then syncs the directory so the rename
//! itself is durable. The directory is `/var/lib/pezate-exec` (root only).

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub use pezate_rollback_core::state::MAX_STATE;

/// A state file at `dir/name`.
#[derive(Debug, Clone)]
pub struct StateFile {
    dir: PathBuf,
    name: String,
}

impl StateFile {
    /// The state file `name` in `dir`. `name` is a plain file name. `dir`
    /// must be a real directory (not a link) owned by `owner` (root in
    /// production) with no access for group or others.
    pub fn new(dir: impl Into<PathBuf>, name: &str, owner: u32) -> std::io::Result<StateFile> {
        use std::os::unix::fs::MetadataExt;
        if name.is_empty() || name.contains('/') || name.starts_with('.') {
            return Err(ErrorKind::InvalidInput.into());
        }
        let dir = dir.into();
        let m = fs::symlink_metadata(&dir)?;
        if !m.is_dir() || m.uid() != owner || m.mode() & 0o077 != 0 {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(StateFile {
            dir,
            name: name.to_string(),
        })
    }

    fn path(&self) -> PathBuf {
        self.dir.join(&self.name)
    }

    /// Another file `name` in the same directory, checked when this one
    /// was made, under the same rules for `name`. Written and read the
    /// same way.
    pub fn sibling(&self, name: &str) -> std::io::Result<StateFile> {
        if name.is_empty() || name.contains('/') || name.starts_with('.') {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(StateFile {
            dir: self.dir.clone(),
            name: name.to_string(),
        })
    }

    /// Replace the state with `bytes`, durably. The file is mode 0600.
    pub fn save(&self, bytes: &[u8]) -> std::io::Result<()> {
        self.save_mode(bytes, 0o600)
    }

    /// [`StateFile::save`] with the new file's permission bits set to
    /// exactly `mode` (`0o777` at most), whatever the umask.
    pub fn save_mode(&self, bytes: &[u8], mode: u32) -> std::io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        if mode & !0o777 != 0 {
            return Err(ErrorKind::InvalidInput.into());
        }
        let tmp = self.dir.join(format!(".{}.tmp", self.name));
        // A leftover from a crash during an earlier save is discarded.
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        // The umask may have taken bits away from `mode`.
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, self.path())?;
        sync_dir(&self.dir)
    }

    /// Remove the file, durably (the directory is synced after). None
    /// there is no error.
    pub fn remove(&self) -> std::io::Result<()> {
        match fs::remove_file(self.path()) {
            Ok(()) => sync_dir(&self.dir),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Whether anything (a file, a link, a directory) has this name,
    /// without opening or reading it.
    pub fn exists(&self) -> std::io::Result<bool> {
        match fs::symlink_metadata(self.path()) {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Read the state back; `None` if there is none yet.
    pub fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        let f = match File::open(self.path()) {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut buf = Vec::new();
        f.take(MAX_STATE + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > MAX_STATE {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(Some(buf))
    }
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir)?.sync_all()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A temporary directory, removed with its contents on drop, also when
    /// the test panics.
    struct TmpDir(std::path::PathBuf);

    impl Drop for TmpDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for TmpDir {
        type Target = std::path::Path;
        fn deref(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl AsRef<std::path::Path> for TmpDir {
        fn as_ref(&self) -> &std::path::Path {
            &self.0
        }
    }

    fn dir(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!("pezate-state-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        TmpDir(d)
    }

    fn me() -> u32 {
        use std::os::unix::fs::MetadataExt;
        fs::metadata("/proc/self").unwrap().uid()
    }

    #[test]
    fn save_and_load() {
        let d = dir("a");
        let s = StateFile::new(&*d, "state.json", me()).unwrap();
        // The directory must be closed to others and owned by the owner.
        assert!(StateFile::new(&*d, "state.json", me().wrapping_add(1)).is_err());
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(StateFile::new(&*d, "state.json", me()).is_err());
        fs::set_permissions(&d, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(s.load().unwrap(), None);
        s.save(b"one").unwrap();
        s.save(b"two").unwrap();
        assert_eq!(s.load().unwrap().as_deref(), Some(&b"two"[..]));
        let mode = fs::metadata(d.join("state.json"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // No temporary file is left behind.
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        // A leftover temporary file from a crash does not block saving.
        fs::write(d.join(".state.json.tmp"), b"partial").unwrap();
        s.save(b"three").unwrap();
        assert_eq!(s.load().unwrap().as_deref(), Some(&b"three"[..]));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn save_mode_sets_exactly_the_mode() {
        let d = dir("mode");
        let s = StateFile::new(&*d, "state.json", me()).unwrap();
        let m = s.sibling("busy").unwrap();
        for mode in [0o644, 0o600, 0o644] {
            m.save_mode(b"idle\n", mode).unwrap();
            let got = fs::metadata(d.join("busy")).unwrap().permissions().mode();
            assert_eq!(got & 0o777, mode, "{mode:o}");
        }
        assert_eq!(m.load().unwrap().as_deref(), Some(&b"idle\n"[..]));
        assert!(m.save_mode(b"x", 0o4755).is_err());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn remove_takes_the_file_and_none_is_no_error() {
        let d = dir("rm");
        let s = StateFile::new(&*d, "state.json", me()).unwrap();
        let other = s.sibling("other.json").unwrap();
        s.save(b"one").unwrap();
        other.save(b"two").unwrap();
        s.remove().unwrap();
        assert_eq!(s.load().unwrap(), None);
        s.remove().unwrap();
        assert_eq!(other.load().unwrap().as_deref(), Some(&b"two"[..]));
        // A directory by that name is not removed.
        fs::create_dir(d.join("state.json")).unwrap();
        assert!(s.remove().is_err());
        assert!(d.join("state.json").is_dir());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn names_are_plain() {
        for bad in ["", "a/b", ".hidden"] {
            assert!(StateFile::new("/tmp", bad, 0).is_err(), "{bad}");
        }
    }
}

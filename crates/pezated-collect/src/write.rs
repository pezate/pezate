// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Replacing a feed file atomically.
//!
//! The new bytes go to `.<name>.tmp` in the same directory, created new
//! (never through an existing name or symlink), given mode 0640 (so the
//! planner, in the collector's group, can read it whatever the umask),
//! flushed with fsync, and renamed over `<name>`; then the directory is
//! fsynced. A reader sees either the old file or the new one, never a
//! part. On any failure the temporary file is removed and the old feed is
//! left as it was.
//!
//! The collector is the only writer of its feed and status directories,
//! and only one run goes on at a time (it holds the lock in its state
//! directory before it writes anything, [`crate::lock`]), so a
//! `.<name>.tmp` found here was left by a run that ended early and is
//! removed before writing.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Mode of a feed file.
pub const FEED_MODE: u32 = 0o640;

/// Write `bytes` as `dir/name`, atomically, with [`FEED_MODE`]. `name`
/// must be a plain file name. Error codes: `bad_name`, `feed_dir_not_dir`,
/// `tmp_failed`, `write_failed`, `rename_failed`, `sync_dir_failed`.
pub fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), &'static str> {
    write_atomic_mode(dir, name, bytes, FEED_MODE)
}

/// [`write_atomic`] with the file mode `mode` instead of [`FEED_MODE`].
/// The mode is set on the open temporary file before any byte is written,
/// so the file never has wider access than `mode`.
pub fn write_atomic_mode(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    mode: u32,
) -> Result<(), &'static str> {
    let plain = !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'));
    if !plain {
        return Err("bad_name");
    }
    let meta = fs::symlink_metadata(dir).map_err(|_| "feed_dir_not_dir")?;
    if !meta.file_type().is_dir() {
        return Err("feed_dir_not_dir");
    }
    let tmp = dir.join(format!(".{name}.tmp"));
    match fs::symlink_metadata(&tmp) {
        Ok(m) if m.file_type().is_dir() => return Err("tmp_failed"),
        Ok(_) => fs::remove_file(&tmp).map_err(|_| "tmp_failed")?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("tmp_failed"),
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|_| "tmp_failed")?;
    let written = file
        .set_permissions(fs::Permissions::from_mode(mode))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all());
    drop(file);
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("write_failed");
    }
    if fs::rename(&tmp, dir.join(name)).is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("rename_failed");
    }
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| "sync_dir_failed")
}

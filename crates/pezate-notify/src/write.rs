// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Replacing a file of the notifier's state directory atomically.
//!
//! The same steps as the collector's feeds: the bytes go to
//! `.<name>.tmp` in the same directory, created new (never through an
//! existing name or link) with the final mode set before any byte is
//! written, flushed, renamed over `<name>`, and the directory is synced.
//! A reader sees the old file or the new one, never a part. The notifier
//! is the only writer of its directory (one run at a time, from its path
//! unit), so a `.<name>.tmp` left by a crashed run is removed first.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

/// Write `bytes` as `dir/name`, atomically, with `mode`. `name` must be a
/// plain file name. Error codes: `bad_name`, `dir_not_dir`, `tmp_failed`,
/// `write_failed`, `rename_failed`, `sync_dir_failed`.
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
    let meta = fs::symlink_metadata(dir).map_err(|_| "dir_not_dir")?;
    if !meta.file_type().is_dir() {
        return Err("dir_not_dir");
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

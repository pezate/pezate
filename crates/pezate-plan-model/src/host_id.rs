// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The host id the executor publishes, and its strict reader.
//!
//! The executor makes the host id at its first start and keeps it in its
//! state file; that id is the one every procedure must carry. At every
//! start the executor publishes it as [`HOST_ID_FILE`]
//! (`/run/pezate-exec/host_id`): mode 0644, owned by the executor, exactly
//! 32 lowercase hex digits and a newline ([`encode`]). The planner and the
//! notifier read it with [`read_file`], so the id they put in a procedure
//! or a notification is the executor's own.

use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// Where the executor publishes its host id.
pub const HOST_ID_FILE: &str = "/run/pezate-exec/host_id";
/// The executor's user, who alone may own [`HOST_ID_FILE`].
pub const EXEC_USER: &str = "pezate-exec";
/// Mode the executor gives the file.
pub const HOST_ID_MODE: u32 = 0o644;
/// Largest file accepted, in bytes.
pub const MAX_HOST_ID_FILE_BYTES: u64 = 64;

/// A host id: 32 lowercase hex digits.
pub fn is_host_id(s: &str) -> bool {
    s.len() == 32
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The file's content for `id`: the id and a newline.
pub fn encode(id: &str) -> String {
    format!("{id}\n")
}

/// The host id in the file's bytes: exactly 32 lowercase hex digits with
/// an optional final newline, nothing else.
pub fn parse(bytes: &[u8]) -> Option<String> {
    let b = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    let s = std::str::from_utf8(b).ok()?;
    is_host_id(s).then(|| s.to_string())
}

fn check_meta(m: &std::fs::Metadata, owner: u32) -> Result<(), &'static str> {
    if !m.file_type().is_file() {
        return Err("host_id_not_file");
    }
    if m.uid() != owner {
        return Err("host_id_wrong_owner");
    }
    if m.mode() & 0o022 != 0 {
        return Err("host_id_writable");
    }
    if m.len() > MAX_HOST_ID_FILE_BYTES {
        return Err("host_id_invalid");
    }
    Ok(())
}

/// Read the host id file at `path` strictly; it must belong to uid
/// `owner` (the executor's).
///
/// Refused with a stable code: missing, unreadable or replaced between the
/// check and the open (`host_id_unreadable`); a symbolic link or anything
/// but a regular file (`host_id_not_file`); another owner
/// (`host_id_wrong_owner`); writable by group or others
/// (`host_id_writable`); larger than [`MAX_HOST_ID_FILE_BYTES`] or not
/// [`parse`]-able (`host_id_invalid`).
///
/// The path is checked with `symlink_metadata` first, so a link, a FIFO or
/// a device is never opened; then it is opened and the opened file's device
/// and inode are compared with the checked ones, and owner, mode and size
/// are checked again on the opened file. Only the executor can write
/// `/run/pezate-exec`, so only it could swap the file in between.
pub fn read_file(path: &Path, owner: u32) -> Result<String, &'static str> {
    let before = std::fs::symlink_metadata(path).map_err(|_| "host_id_unreadable")?;
    check_meta(&before, owner)?;
    let file = std::fs::File::open(path).map_err(|_| "host_id_unreadable")?;
    let now = file.metadata().map_err(|_| "host_id_unreadable")?;
    if now.dev() != before.dev() || now.ino() != before.ino() {
        return Err("host_id_unreadable");
    }
    check_meta(&now, owner)?;
    let mut buf = Vec::new();
    file.take(MAX_HOST_ID_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "host_id_unreadable")?;
    if buf.len() as u64 > MAX_HOST_ID_FILE_BYTES {
        return Err("host_id_invalid");
    }
    parse(&buf).ok_or("host_id_invalid")
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    static N: AtomicUsize = AtomicUsize::new(0);

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir() -> Dir {
        let d = std::env::temp_dir().join(format!(
            "pezate-host-id-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn put(d: &Dir, bytes: &[u8], mode: u32) -> (std::path::PathBuf, u32) {
        let p = d.0.join("host_id");
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        let uid = std::fs::metadata(&p).unwrap().uid();
        (p, uid)
    }

    #[test]
    fn parse_is_exact() {
        assert_eq!(parse(encode(ID).as_bytes()).as_deref(), Some(ID));
        assert_eq!(parse(ID.as_bytes()).as_deref(), Some(ID));
        for bad in [
            format!("{ID}\n\n"),
            format!(" {ID}\n"),
            format!("{ID} \n"),
            format!("{ID}\r\n"),
            ID.to_uppercase(),
            ID[..31].to_string(),
            format!("{ID}0"),
            "g".repeat(32),
            String::new(),
        ] {
            assert_eq!(parse(bad.as_bytes()), None, "{bad:?}");
        }
    }

    #[test]
    fn reads_a_good_file() {
        let d = dir();
        let (p, uid) = put(&d, encode(ID).as_bytes(), 0o644);
        assert_eq!(read_file(&p, uid).as_deref(), Ok(ID));
        let (p, uid) = put(&d, ID.as_bytes(), 0o400);
        assert_eq!(read_file(&p, uid).as_deref(), Ok(ID));
    }

    #[test]
    fn refuses_each_bad_case() {
        let d = dir();
        let (p, uid) = put(&d, encode(ID).as_bytes(), 0o644);
        // Missing.
        assert_eq!(read_file(&d.0.join("none"), uid), Err("host_id_unreadable"));
        // A link to a good file.
        let link = d.0.join("link");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert_eq!(read_file(&link, uid), Err("host_id_not_file"));
        // A directory.
        assert_eq!(read_file(&d.0, uid), Err("host_id_not_file"));
        // Another owner (the owner is faked).
        assert_eq!(
            read_file(&p, uid.wrapping_add(1)),
            Err("host_id_wrong_owner")
        );
        // Writable by group or others.
        for mode in [0o664, 0o646, 0o666] {
            let (p, uid) = put(&d, encode(ID).as_bytes(), mode);
            assert_eq!(read_file(&p, uid), Err("host_id_writable"), "{mode:o}");
        }
        // Too long, even if it starts with a good id.
        let long = format!("{ID}\n{}", "0".repeat(40));
        let (p, uid) = put(&d, long.as_bytes(), 0o644);
        assert_eq!(read_file(&p, uid), Err("host_id_invalid"));
        // Bad hex.
        for bad in [ID.to_uppercase(), "z".repeat(32), format!("{ID}\n\n")] {
            let (p, uid) = put(&d, bad.as_bytes(), 0o644);
            assert_eq!(read_file(&p, uid), Err("host_id_invalid"), "{bad:?}");
        }
    }
}

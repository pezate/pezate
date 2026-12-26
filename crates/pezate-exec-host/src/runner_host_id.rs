// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The host id the root runner trusts, from a file only root can write.
//!
//! The executor keeps its host id in its own state and publishes it in
//! `/run/pezate-exec/host_id` for the planner and the notifier. The
//! runner, which runs as root, must not take the host id from a file the
//! executor owns: a compromised executor could then name another host's
//! id. It reads [`RUNNER_HOST_ID_FILE`] instead
//! (`/var/lib/pezate-runner/host_id`, in the directory of the runner's
//! store and tombstones), which the package writes as root at install:
//!
//! - a regular file, owned by root (uid 0), mode 0644 (group and others
//!   may not write it);
//! - exactly 32 lowercase hex digits, with an optional final newline,
//!   nothing else (at most [`MAX_BYTES`] bytes).
//!
//! [`read`] is the one check, used by the runner (which refuses on any
//! error) and by the executor at its start (which adopts the value at its
//! first start, and refuses to start when it holds another one).

use std::io::Read;
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

/// Where the package writes the host id for the runner.
pub const RUNNER_HOST_ID_FILE: &str = "/var/lib/pezate-runner/host_id";
/// The owner the file must have in production (root).
pub const OWNER: u32 = 0;
/// The mode the package gives the file.
pub const MODE: u32 = 0o644;
/// Largest file accepted, in bytes: 32 hex digits and a newline.
pub const MAX_BYTES: u64 = 33;

/// The file is not there, or a directory on the way to it is not
/// (`ENOENT`). The only code that says the package has not written it.
pub const MISSING: &str = "runner_host_id_missing";
/// A symbolic link at the file or on the way to it (`ELOOP`).
pub const LINK: &str = "runner_host_id_link";
/// Not a regular file: a directory, a FIFO, a socket (`ENXIO`) or a
/// device (also `ENODEV` when it has no driver).
pub const NOT_FILE: &str = "runner_host_id_not_file";
/// Opening was refused (`EACCES`, `EPERM`): the file is not readable, or
/// a directory on the way may not be searched.
pub const DENIED: &str = "runner_host_id_denied";
/// Something on the way to the file is not a directory (`ENOTDIR`).
pub const PARENT_NOT_DIR: &str = "runner_host_id_parent_not_dir";
/// Owned by another user than the one asked for.
pub const WRONG_OWNER: &str = "runner_host_id_wrong_owner";
/// Group or others may write it.
pub const WRITABLE: &str = "runner_host_id_writable";
/// Larger than [`MAX_BYTES`], or not of the exact form.
pub const INVALID: &str = "runner_host_id_invalid";
/// Any other failure to open or read it.
pub const UNREADABLE: &str = "runner_host_id_unreadable";

/// Every error code of [`read`], in a fixed order.
pub const ALL: &[&str] = &[
    MISSING,
    LINK,
    NOT_FILE,
    DENIED,
    PARENT_NOT_DIR,
    WRONG_OWNER,
    WRITABLE,
    INVALID,
    UNREADABLE,
];

/// Whether the error `code` of [`read`] says the file is there (or the
/// path to it is) but not as the package left it: every code of [`ALL`]
/// but [`MISSING`]. The package does not change a path that is already
/// there, so reinstalling or reconfiguring does not clear these; only
/// [`MISSING`] is cleared that way.
pub fn untrusted(code: &str) -> bool {
    code != MISSING && ALL.contains(&code)
}

/// The host id in `path`, which must be owned by `owner` ([`OWNER`] in
/// production; a test passes its own uid).
///
/// The absolute `path` is opened from `/` with `openat2`
/// (`RESOLVE_NO_SYMLINKS | RESOLVE_BENEATH`, and `O_NOFOLLOW |
/// O_NONBLOCK | O_NOCTTY`, so a link anywhere is [`LINK`] and a FIFO does
/// not block; see [`open_error`] for the other open errors), then checked on the open descriptor with `fstat`: a
/// regular file ([`NOT_FILE`]), owned by `owner` ([`WRONG_OWNER`]), not
/// writable by group or others ([`WRITABLE`]), at most [`MAX_BYTES`]
/// ([`INVALID`]). The bytes read must be 32 lowercase hex digits with an
/// optional final newline ([`INVALID`]). Anything else is
/// [`UNREADABLE`].
pub fn read(path: &Path, owner: u32) -> Result<String, &'static str> {
    let text = path.to_str().ok_or(UNREADABLE)?;
    let rel = text.strip_prefix('/').ok_or(UNREADABLE)?;
    if rel.is_empty() {
        return Err(NOT_FILE);
    }
    let root = crate::bootfiles::open_root(Path::new("/")).map_err(|_| UNREADABLE)?;
    let fd = match pezate_safe_open::openat2(
        &root,
        rel,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::BENEATH,
    ) {
        Ok(fd) => fd,
        Err(e) => return Err(open_error(e)),
    };
    let st = rustix::fs::fstat(&fd).map_err(|_| UNREADABLE)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(NOT_FILE);
    }
    if st.st_uid != owner {
        return Err(WRONG_OWNER);
    }
    if st.st_mode & 0o022 != 0 {
        return Err(WRITABLE);
    }
    if u64::try_from(st.st_size).unwrap_or(u64::MAX) > MAX_BYTES {
        return Err(INVALID);
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| UNREADABLE)?;
    if buf.len() as u64 > MAX_BYTES {
        return Err(INVALID);
    }
    pezate_plan_model::host_id::parse(&buf).ok_or(INVALID)
}

/// The code of [`read`] for an open error, from openat2(2) and open(2):
/// only `ENOENT` (the file, or a directory on the way, does not exist) is
/// [`MISSING`]. `ELOOP` (a link, refused by `RESOLVE_NO_SYMLINKS` and
/// `O_NOFOLLOW`) is [`LINK`]; `ENXIO` (a socket, or a device without a
/// driver) and `ENODEV` (a device without a driver) are [`NOT_FILE`];
/// `EACCES` and `EPERM` are [`DENIED`]; `ENOTDIR` is [`PARENT_NOT_DIR`];
/// any other (such as `EXDEV` from `RESOLVE_BENEATH`, or `EIO`) is
/// [`UNREADABLE`]. The errno itself is never part of the code.
fn open_error(e: Errno) -> &'static str {
    match e {
        Errno::NOENT => MISSING,
        Errno::LOOP => LINK,
        Errno::NXIO | Errno::NODEV => NOT_FILE,
        Errno::ACCESS | Errno::PERM => DENIED,
        Errno::NOTDIR => PARENT_NOT_DIR,
        _ => UNREADABLE,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    static N: AtomicUsize = AtomicUsize::new(0);

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir() -> Dir {
        let d = std::env::temp_dir().join(format!(
            "pezate-runner-host-id-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn put(d: &Dir, name: &str, bytes: &[u8], mode: u32) -> (PathBuf, u32) {
        let p = d.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        let uid = std::fs::metadata(&p).unwrap().uid();
        (p, uid)
    }

    #[test]
    fn reads_a_good_file() {
        let d = dir();
        let (p, uid) = put(&d, "a", format!("{ID}\n").as_bytes(), 0o644);
        assert_eq!(read(&p, uid).as_deref(), Ok(ID));
        let (p, uid) = put(&d, "b", ID.as_bytes(), 0o444);
        assert_eq!(read(&p, uid).as_deref(), Ok(ID));
    }

    #[test]
    fn refuses_each_bad_case() {
        let d = dir();
        let (good, uid) = put(&d, "good", format!("{ID}\n").as_bytes(), 0o644);
        // Missing.
        assert_eq!(read(&d.0.join("none"), uid), Err(MISSING));
        // A link to a good file, and a link on the way.
        let link = d.0.join("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert_eq!(read(&link, uid), Err(LINK));
        let dir_link = d.0.join("dlink");
        std::os::unix::fs::symlink(&d.0, &dir_link).unwrap();
        assert_eq!(read(&dir_link.join("good"), uid), Err(LINK));
        // A directory.
        assert_eq!(read(&d.0, uid), Err(NOT_FILE));
        // Another owner: the owner asked for is injected, so no root is
        // needed (production asks for uid 0).
        assert_eq!(read(&good, uid.wrapping_add(1)), Err(WRONG_OWNER));
        // Writable by group or others.
        for mode in [0o664, 0o646, 0o666, 0o624] {
            let (p, uid) = put(&d, "w", format!("{ID}\n").as_bytes(), mode);
            assert_eq!(read(&p, uid), Err(WRITABLE), "{mode:o}");
        }
        // Too long, even when it starts with a good id.
        for long in [format!("{ID}\n\n"), format!("{ID}\n{}", "0".repeat(40))] {
            let (p, uid) = put(&d, "long", long.as_bytes(), 0o644);
            assert_eq!(read(&p, uid), Err(INVALID), "{long:?}");
        }
        // Not of the exact form.
        for bad in [
            ID.to_uppercase(),
            "z".repeat(32),
            ID[..31].to_string(),
            format!("{} \n", &ID[..31]),
            format!("{}\r\n", &ID[..31]),
            String::new(),
        ] {
            let (p, uid) = put(&d, "bad", bad.as_bytes(), 0o644);
            assert_eq!(read(&p, uid), Err(INVALID), "{bad:?}");
        }
        // Not absolute.
        assert_eq!(read(Path::new("host_id"), uid), Err(UNREADABLE));
    }

    /// Whether this process runs as root, which reads any file: from the
    /// owner of a file it makes.
    fn as_root(d: &Dir) -> bool {
        let p = d.0.join("whoami");
        std::fs::write(&p, b"").unwrap();
        std::fs::metadata(&p).unwrap().uid() == 0
    }

    #[test]
    fn only_an_absent_path_is_missing() {
        let d = dir();
        let uid = std::fs::metadata(&d.0).unwrap().uid();
        // The file, and a directory on the way, absent.
        assert_eq!(read(&d.0.join("none"), uid), Err(MISSING));
        assert_eq!(read(&d.0.join("none").join("host_id"), uid), Err(MISSING));
        // A regular file where a directory on the way should be.
        let (file, uid) = put(&d, "file", format!("{ID}\n").as_bytes(), 0o644);
        assert_eq!(read(&file.join("host_id"), uid), Err(PARENT_NOT_DIR));
    }

    #[test]
    fn a_link_at_any_part_of_the_path_is_a_link_not_missing() {
        let d = dir();
        // A good file at real/sub/host_id, reachable through links.
        let sub = d.0.join("real").join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        let (good, uid) = put(&d, "real/sub/host_id", format!("{ID}\n").as_bytes(), 0o644);
        assert_eq!(read(&good, uid).as_deref(), Ok(ID));
        // The parent directory itself a link to the directory holding it.
        let parent = d.0.join("parent");
        std::os::unix::fs::symlink(&sub, &parent).unwrap();
        // A directory higher up a link: lnk/sub/host_id.
        let upper = d.0.join("lnk");
        std::os::unix::fs::symlink(d.0.join("real"), &upper).unwrap();
        // A relative link on the way, and a link to a link.
        let rel = d.0.join("rel");
        std::os::unix::fs::symlink("real", &rel).unwrap();
        let chain = d.0.join("chain");
        std::os::unix::fs::symlink(&parent, &chain).unwrap();
        // The file itself a link, under real directories.
        let last = sub.join("last");
        std::os::unix::fs::symlink(&good, &last).unwrap();
        for p in [
            parent.join("host_id"),
            upper.join("sub").join("host_id"),
            rel.join("sub").join("host_id"),
            chain.join("host_id"),
            last,
        ] {
            let r = read(&p, uid);
            assert_eq!(r, Err(LINK), "{}", p.display());
            assert!(untrusted(r.unwrap_err()), "{}", p.display());
        }
        // A dangling link on the way is still a link, not missing.
        let dangling = d.0.join("dangling");
        std::os::unix::fs::symlink(d.0.join("none"), &dangling).unwrap();
        assert_eq!(read(&dangling.join("host_id"), uid), Err(LINK));
        assert_eq!(read(&dangling, uid), Err(LINK));
    }

    #[test]
    fn a_socket_a_fifo_or_a_device_is_not_a_file() {
        let d = dir();
        let uid = std::fs::metadata(&d.0).unwrap().uid();
        // A socket: open(2) answers ENXIO.
        let sock = d.0.join("sock");
        let _listener = std::os::unix::net::UnixListener::bind(&sock).unwrap();
        assert_eq!(read(&sock, uid), Err(NOT_FILE));
        // A FIFO: opened without blocking (O_NONBLOCK), then fstat.
        let dfd =
            rustix::fs::open(&d.0, OFlags::RDONLY | OFlags::DIRECTORY, Mode::empty()).unwrap();
        rustix::fs::mknodat(&dfd, "fifo", FileType::Fifo, Mode::from_raw_mode(0o644), 0).unwrap();
        assert_eq!(read(&d.0.join("fifo"), uid), Err(NOT_FILE));
        // A device: one every Linux system has (making one needs root).
        let null = Path::new("/dev/null");
        if std::fs::symlink_metadata(null).is_ok_and(|m| !m.file_type().is_symlink()) {
            assert_eq!(read(null, OWNER), Err(NOT_FILE));
        }
    }

    #[test]
    fn a_file_or_directory_that_may_not_be_read_is_denied() {
        let d = dir();
        if as_root(&d) {
            // Root reads and searches whatever the mode says.
            return;
        }
        let (p, uid) = put(&d, "unreadable", format!("{ID}\n").as_bytes(), 0o000);
        assert_eq!(read(&p, uid), Err(DENIED));
        let sub = d.0.join("sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("host_id"), format!("{ID}\n")).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o600)).unwrap();
        let r = read(&sub.join("host_id"), uid);
        // Searchable again, so that the directory can be removed.
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(r, Err(DENIED));
    }

    #[test]
    fn maps_each_open_error_to_its_code() {
        for (e, code) in [
            (Errno::NOENT, MISSING),
            (Errno::LOOP, LINK),
            (Errno::NXIO, NOT_FILE),
            (Errno::NODEV, NOT_FILE),
            (Errno::ACCESS, DENIED),
            (Errno::PERM, DENIED),
            (Errno::NOTDIR, PARENT_NOT_DIR),
            (Errno::XDEV, UNREADABLE),
            (Errno::IO, UNREADABLE),
            (Errno::NAMETOOLONG, UNREADABLE),
        ] {
            assert_eq!(open_error(e), code, "{e:?}");
        }
    }

    #[test]
    fn the_codes_are_fixed_ascii() {
        for c in ALL {
            assert!(c.starts_with("runner_host_id_"), "{c}");
            assert!(
                c.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{c}"
            );
        }
        let set: std::collections::BTreeSet<_> = ALL.iter().collect();
        assert_eq!(set.len(), ALL.len());
    }

    #[test]
    fn tells_an_untrusted_file_from_a_missing_one() {
        for c in [
            LINK,
            NOT_FILE,
            DENIED,
            PARENT_NOT_DIR,
            WRONG_OWNER,
            WRITABLE,
            INVALID,
            UNREADABLE,
        ] {
            assert!(untrusted(c), "{c}");
        }
        for c in [MISSING, "other", ""] {
            assert!(!untrusted(c), "{c}");
        }
    }
}

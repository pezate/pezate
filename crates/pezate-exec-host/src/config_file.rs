// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the executor's configuration and its trust material from disk.
//!
//! The configuration (`/etc/pezate/pezate.toml`) and what it points to
//! (the approvers' keys in `approval.signers`, the trusted sources in
//! `level_b.sources`, the AI CA in `ai.ca_file`) decide what pezate trusts.
//! Anyone who could change them, or redirect them with a symbolic link,
//! could approve procedures. So everything here is opened:
//!
//! - with `openat2` and `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, so
//!   no link is followed anywhere in the path. Where `openat2` answers
//!   `ENOSYS` (a kernel before 5.6, or systemd's `RestrictSUIDSGID=yes`
//!   filter), [`pezate_safe_open`] walks the path one component at a time
//!   with the same checks; there is no fallback to an `openat` that
//!   follows links, and any other error of `openat2` refuses the read;
//! - one component at a time below a base directory (`/etc/pezate` in
//!   production), through the descriptor of the directory above, and each
//!   directory and the target must belong to the configured owner (root in
//!   production) and not be writable by group or others.
//!
//! The directories above the base (`/` and `/etc` in production) are not
//! checked for owner or mode: tests cannot own them, and on a real host
//! only root can change them anyway. They are still resolved without
//! following links.
//!
//! The configuration readers and the checked opens live in the rollback
//! host crate, which the root rollback helper links; the configuration
//! readers are re-exported here under their old names. The trust material
//! and the polkit record are read here, with those opens.
//!
//! Errors carry a stable code only (and, for a parse error, the field);
//! never file contents or the names of entries.

#[cfg(test)]
use std::fmt;
use std::os::fd::OwnedFd;

use rustix::fs::{self as rfs, FileType, Mode, OFlags};

use pezate_rollback_host::config_file::{
    check_owner, components, from_errno, is_name, is_type, open_dir_from_root, open_file_in,
    read_limited, BELOW,
};
pub use pezate_rollback_host::config_file::{
    load, load_bytes, load_dropping_replaced, ConfigFileError, CONFIG_DIR,
    CONFIG_NOT_WORLD_READABLE, CONFIG_WRONG_GROUP,
};

/// Most entries in a trust directory.
pub const MAX_TRUST_ENTRIES: usize = 256;
/// Largest file in a trust directory, in bytes.
pub const MAX_TRUST_FILE: u64 = 64 * 1024;
/// Largest single trust file ([`read_trust_file`], for `ai.ca_file`), in
/// bytes. Larger than [`MAX_TRUST_FILE`] because a CA bundle may be a copy
/// of a whole system bundle, which is a few hundred KiB.
pub const MAX_CA_FILE: u64 = 1024 * 1024;

fn err(code: &'static str) -> ConfigFileError {
    ConfigFileError { code, field: None }
}

/// Read the record `name` that `pezate-config-apply` leaves in `dir`
/// (`polkit-applied` in `/etc/pezate`, see [`pezate_config::applied`]),
/// with the same checks as [`load`]: no link followed in any component,
/// `dir` and the file owned by `owner` and not writable by group or
/// others, a regular file, at most
/// [`pezate_config::applied::MAX_APPLIED_BYTES`] bytes. Only the bytes are
/// returned; [`pezate_config::applied::PolkitApplied::parse`] checks them.
/// A missing file is `not_found`.
pub fn read_polkit_applied(dir: &str, name: &str, owner: u32) -> Result<Vec<u8>, ConfigFileError> {
    if !is_name(name) {
        return Err(err("bad_name"));
    }
    let d = open_dir_from_root(dir, owner)?;
    let (fd, st) = open_file_in(&d, name, owner)?;
    read_limited(
        fd,
        st.st_size,
        pezate_config::applied::MAX_APPLIED_BYTES as u64,
    )
}

/// What the target of a trust path must be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Want {
    Dir,
    File,
}

/// Open `path`, strictly below `base`, one component at a time from
/// `base`, checking owner and mode of `base`, of every directory between
/// and of the target. Directories above `base` are only resolved without
/// links, not checked (see the module documentation).
fn open_trust(
    base: &str,
    path: &str,
    owner: u32,
    want: Want,
) -> Result<(OwnedFd, rfs::Stat), ConfigFileError> {
    let base_parts = components(base)?;
    let parts = components(path)?;
    if parts.len() <= base_parts.len() || parts[..base_parts.len()] != base_parts[..] {
        return Err(err("outside_base"));
    }
    if want == Want::File && path.ends_with('/') {
        return Err(err("bad_path"));
    }
    let mut cur = open_dir_from_root(base, owner)?;
    // Directories are opened without O_NOFOLLOW: with O_DIRECTORY it would
    // turn a link into ENOTDIR. RESOLVE_NO_SYMLINKS refuses it as ELOOP.
    let below = &parts[base_parts.len()..];
    let (leaf, between) = below.split_last().ok_or(err("bad_path"))?;
    for comp in between {
        let fd = pezate_safe_open::openat2(
            &cur,
            *comp,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            BELOW,
        )
        .map_err(from_errno)?;
        let st = rfs::fstat(&fd).map_err(from_errno)?;
        check_owner(&st, owner)?;
        cur = fd;
    }
    match want {
        Want::File => open_file_in(&cur, leaf, owner),
        Want::Dir => {
            let fd = pezate_safe_open::openat2(
                &cur,
                *leaf,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                BELOW,
            )
            .map_err(from_errno)?;
            let st = rfs::fstat(&fd).map_err(from_errno)?;
            if !is_type(&st, FileType::Directory) {
                return Err(err("not_directory"));
            }
            check_owner(&st, owner)?;
            Ok((fd, st))
        }
    }
}

/// Open a trust directory (`approval.signers`, `level_b.sources`) below
/// [`CONFIG_DIR`]. Same as [`open_trust_dir_in`] with that base.
pub fn open_trust_dir(path: &str, owner: u32) -> Result<OwnedFd, ConfigFileError> {
    open_trust_dir_in(CONFIG_DIR, path, owner)
}

/// Open `path` as a directory strictly below `base`, reached with no link
/// in any component, after checking that `base`, every directory between
/// and `path` itself belong to `owner` and are not writable by group or
/// others. `base` itself is resolved from `/` without links; what is above
/// it is not checked for owner (tests pass a temporary directory).
///
/// The returned descriptor (opened `O_RDONLY | O_DIRECTORY`) is what was
/// checked. Callers must read the directory only through it (for example
/// with `openat2` and `RESOLVE_BENEATH`, or [`list_trust_dir_in`]) and
/// never open `path` again by name: the path may point elsewhere by then.
pub fn open_trust_dir_in(base: &str, path: &str, owner: u32) -> Result<OwnedFd, ConfigFileError> {
    open_trust(base, path, owner, Want::Dir).map(|(fd, _)| fd)
}

/// Read a trust file (`ai.ca_file`) below [`CONFIG_DIR`]. Same as
/// [`read_trust_file_in`] with that base.
pub fn read_trust_file(path: &str, owner: u32) -> Result<Vec<u8>, ConfigFileError> {
    read_trust_file_in(CONFIG_DIR, path, owner)
}

/// Check `path` as in [`open_trust_dir_in`], for a regular file, and
/// return its content, read through the checked descriptor, at most
/// [`MAX_CA_FILE`] bytes. Callers must use only the returned bytes and
/// never open `path` again by name.
pub fn read_trust_file_in(base: &str, path: &str, owner: u32) -> Result<Vec<u8>, ConfigFileError> {
    let (fd, st) = open_trust(base, path, owner, Want::File)?;
    read_limited(fd, st.st_size, MAX_CA_FILE)
}

/// Read every file of a trust directory below [`CONFIG_DIR`]. Same as
/// [`list_trust_dir_in`] with that base.
pub fn list_trust_dir(path: &str, owner: u32) -> Result<Vec<(String, Vec<u8>)>, ConfigFileError> {
    list_trust_dir_in(CONFIG_DIR, path, owner)
}

/// Read every entry of the trust directory `path`, opened and checked by
/// [`open_trust_dir_in`], through that descriptor, sorted by name.
///
/// Every entry must be a regular file owned by `owner`, not writable by
/// group or others, at most [`MAX_TRUST_FILE`] bytes, with a name of
/// `[A-Za-z0-9._-]`; there may be at most [`MAX_TRUST_ENTRIES`]. Anything
/// else (a link, a subdirectory, a FIFO, a bad name) refuses the whole
/// read: skipping it would silently change what is trusted.
pub fn list_trust_dir_in(
    base: &str,
    path: &str,
    owner: u32,
) -> Result<Vec<(String, Vec<u8>)>, ConfigFileError> {
    let dir = open_trust_dir_in(base, path, owner)?;
    // Listed through a duplicate, so `dir` stays usable for the opens.
    let mut names = Vec::new();
    for entry in rfs::Dir::read_from(&dir).map_err(from_errno)? {
        let entry = entry.map_err(from_errno)?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        let name = std::str::from_utf8(raw).map_err(|_| err("bad_entry_name"))?;
        if !is_name(name) {
            return Err(err("bad_entry_name"));
        }
        names.push(name.to_string());
        if names.len() > MAX_TRUST_ENTRIES {
            return Err(err("too_many_entries"));
        }
    }
    names.sort_unstable();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let (fd, st) = open_file_in(&dir, &name, owner)?;
        let bytes = read_limited(fd, st.st_size, MAX_TRUST_FILE)?;
        out.push((name, bytes));
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::{Path, PathBuf};

    const GOOD: &str = "[approval]\nmode = \"manual\"\n";
    const SECRET: &str = "[notify]\nslack_webhook = \"https://hooks.example.invalid/x\"\n";

    fn me() -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    fn my_gid() -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().gid()
    }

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

    /// A fresh directory with mode 0755.
    fn tmp(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!("pezate-cf-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        chmod(&d, 0o755);
        TmpDir(d)
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn put(p: &Path, content: &[u8], mode: u32) {
        std::fs::write(p, content).unwrap();
        chmod(p, mode);
    }

    fn s(p: &Path) -> &str {
        p.to_str().unwrap()
    }

    fn code<T: fmt::Debug>(r: Result<T, ConfigFileError>) -> &'static str {
        r.unwrap_err().code
    }

    #[test]
    fn good_file_loads() {
        let d = tmp("good");
        put(&d.join("pezate.toml"), GOOD.as_bytes(), 0o644);
        let c = load(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(c.approval.mode, pezate_config::Mode::Manual);
        // With a trailing slash on the directory too.
        assert!(load(&format!("{}/", s(&d)), "pezate.toml", me(), my_gid()).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn polkit_applied_is_read_with_the_same_checks() {
        let d = tmp("applied");
        let f = d.join("polkit-applied");
        assert_eq!(
            code(read_polkit_applied(s(&d), "polkit-applied", me())),
            "not_found"
        );
        put(&f, b"x\n", 0o644);
        assert_eq!(
            read_polkit_applied(s(&d), "polkit-applied", me()).unwrap(),
            b"x\n"
        );
        chmod(&f, 0o664);
        assert_eq!(
            code(read_polkit_applied(s(&d), "polkit-applied", me())),
            "writable_by_others"
        );
        chmod(&f, 0o644);
        let big = vec![b'a'; pezate_config::applied::MAX_APPLIED_BYTES + 1];
        put(&f, &big, 0o644);
        assert_eq!(
            code(read_polkit_applied(s(&d), "polkit-applied", me())),
            "too_large"
        );
        std::fs::remove_file(&f).unwrap();
        symlink(d.join("pezate.toml"), &f).unwrap();
        assert_eq!(
            code(read_polkit_applied(s(&d), "polkit-applied", me())),
            "link_in_path"
        );
        assert_eq!(
            code(read_polkit_applied(s(&d), "a/polkit-applied", me())),
            "bad_name"
        );
        let other = me().wrapping_add(1);
        assert!(read_polkit_applied(s(&d), "polkit-applied", other).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn links_owner_and_mode_are_refused() {
        let d = tmp("links");
        let real = d.join("real");
        std::fs::create_dir(&real).unwrap();
        chmod(&real, 0o755);
        put(&real.join("pezate.toml"), GOOD.as_bytes(), 0o644);
        // A link at the file.
        symlink(real.join("pezate.toml"), real.join("l.toml")).unwrap();
        assert_eq!(
            code(load(s(&real), "l.toml", me(), my_gid())),
            "link_in_path"
        );
        // A link at the directory.
        symlink(&real, d.join("ldir")).unwrap();
        assert_eq!(
            code(load(s(&d.join("ldir")), "pezate.toml", me(), my_gid())),
            "link_in_path"
        );
        // A name that is not one component.
        assert_eq!(
            code(load(s(&d), "real/pezate.toml", me(), my_gid())),
            "bad_name"
        );
        assert_eq!(code(load(s(&real), "..", me(), my_gid())), "bad_name");
        // The wrong owner (of the directory, checked first).
        assert_eq!(
            code(load(
                s(&real),
                "pezate.toml",
                me().wrapping_add(1),
                my_gid()
            )),
            "wrong_owner"
        );
        // Group- or other-writable file.
        for mode in [0o664, 0o646] {
            chmod(&real.join("pezate.toml"), mode);
            assert_eq!(
                code(load(s(&real), "pezate.toml", me(), my_gid())),
                "writable_by_others",
                "file {mode:o}"
            );
        }
        chmod(&real.join("pezate.toml"), 0o644);
        // Group- or other-writable directory.
        for mode in [0o775, 0o757] {
            chmod(&real, mode);
            assert_eq!(
                code(load(s(&real), "pezate.toml", me(), my_gid())),
                "writable_by_others",
                "dir {mode:o}"
            );
        }
        chmod(&real, 0o755);
        assert!(load(s(&real), "pezate.toml", me(), my_gid()).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn other_types_missing_and_size() {
        let d = tmp("types");
        // A FIFO is opened without blocking and refused.
        let fifo = d.join("fifo.toml");
        rfs::mknodat(
            rfs::CWD,
            fifo.as_path(),
            FileType::Fifo,
            Mode::from_raw_mode(0o644),
            0,
        )
        .unwrap();
        chmod(&fifo, 0o644);
        assert_eq!(
            code(load(s(&d), "fifo.toml", me(), my_gid())),
            "not_regular"
        );
        // A directory in place of the file.
        std::fs::create_dir(d.join("dir.toml")).unwrap();
        chmod(&d.join("dir.toml"), 0o755);
        assert_eq!(code(load(s(&d), "dir.toml", me(), my_gid())), "not_regular");
        // Missing file and missing directory.
        assert_eq!(code(load(s(&d), "none.toml", me(), my_gid())), "not_found");
        assert_eq!(
            code(load(s(&d.join("none")), "pezate.toml", me(), my_gid())),
            "not_found"
        );
        // A file in place of the directory.
        put(&d.join("plain"), b"x", 0o644);
        assert_eq!(
            code(load(s(&d.join("plain")), "pezate.toml", me(), my_gid())),
            "not_directory"
        );
        // Too large: a sparse file one byte over the limit.
        let max = pezate_config::MAX_BYTES as u64;
        let big = d.join("big.toml");
        put(&big, b"", 0o644);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&big)
            .unwrap()
            .set_len(max + 1)
            .unwrap();
        assert_eq!(code(load(s(&d), "big.toml", me(), my_gid())), "too_large");
        // Exactly at the limit: passes the size check, and then the sparse
        // zeros are refused by the parser.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&big)
            .unwrap()
            .set_len(max)
            .unwrap();
        assert_eq!(code(load(s(&d), "big.toml", me(), my_gid())), "nul");
        // A valid file of exactly the limit loads.
        let mut text = GOOD.as_bytes().to_vec();
        text.push(b'#');
        text.resize(pezate_config::MAX_BYTES - 1, b'a');
        text.push(b'\n');
        put(&d.join("edge.toml"), &text, 0o644);
        assert!(load(s(&d), "edge.toml", me(), my_gid()).is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn parse_errors_and_secrets() {
        let d = tmp("parse");
        put(&d.join("bad.toml"), b"[nope]\n", 0o644);
        let e = load(s(&d), "bad.toml", me(), my_gid()).unwrap_err();
        let want = pezate_config::parse(b"[nope]\n").unwrap_err();
        assert_eq!((e.code, e.field), (want.code, want.field));
        put(
            &d.join("mode.toml"),
            b"[approval]\nmode = \"auto-kev\"\n",
            0o644,
        );
        let e = load(s(&d), "mode.toml", me(), my_gid()).unwrap_err();
        assert_eq!(e.code, "auto_approval_not_available");
        assert_eq!(e.to_string(), "auto_approval_not_available (approval.mode)");
        // A secret is refused by the parser, whatever the mode.
        let f = d.join("secret.toml");
        put(&f, SECRET.as_bytes(), 0o644);
        let e = load(s(&d), "secret.toml", me(), my_gid()).unwrap_err();
        assert_eq!(
            (e.code, e.field),
            ("secret_in_config", Some("notify.slack_webhook"))
        );
        // The old way out, a 0640 file of the executor's group, is gone:
        // the mode is refused before the secret is even read.
        chmod(&f, 0o640);
        assert_eq!(
            code(load(s(&d), "secret.toml", me(), my_gid())),
            "config_not_world_readable"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn group_and_others_must_read_the_file() {
        let d = tmp("readable");
        let f = d.join("pezate.toml");
        put(&f, GOOD.as_bytes(), 0o644);
        assert!(load(s(&d), "pezate.toml", me(), my_gid()).is_ok());
        assert!(load_bytes(s(&d), "pezate.toml", me(), my_gid())
            .is_ok_and(|(_, b)| b == GOOD.as_bytes()));
        // 0444 and 0744 are fine too: group and others can read.
        for mode in [0o444, 0o744] {
            chmod(&f, mode);
            assert!(
                load(s(&d), "pezate.toml", me(), my_gid()).is_ok(),
                "{mode:o}"
            );
        }
        // Group or others cannot read: the planner and the notifier could
        // not, so it is refused here too, with its own code.
        for mode in [0o640, 0o600, 0o604, 0o400, 0o700] {
            chmod(&f, mode);
            let e = load(s(&d), "pezate.toml", me(), my_gid()).unwrap_err();
            assert_eq!(e.code, CONFIG_NOT_WORLD_READABLE, "{mode:o}");
            assert_eq!(e.code, "config_not_world_readable");
            assert_eq!(e.field, None);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `[host] protection_level` on both loaders: the strict one keeps a
    /// bad value as invalid (the executor treats it as PL2), the
    /// protective one drops and reports it. Neither refuses the file.
    #[test]
    fn both_loaders_accept_the_host_table() {
        use pezate_config::{Declaration, ProtectionLevel};
        let d = tmp("host-level");
        let f = d.join("pezate.toml");
        put(&f, b"[host]\nprotection_level = \"PL1\"\n", 0o644);
        let c = load(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(
            c.host.protection_level,
            Declaration::Declared(ProtectionLevel::Pl1)
        );
        let (p, found) = load_dropping_replaced(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(p, c);
        assert!(found.is_empty());
        put(&f, b"[host]\nprotection_level = \"PL 1\"\n", 0o644);
        let c = load(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(c.host.protection_level, Declaration::Invalid);
        let (p, found) = load_dropping_replaced(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(p.host.protection_level, Declaration::NotDeclared);
        assert_eq!(found, ["host.protection_level"]);
        // An unknown key: the strict loader (the executor's) refuses the
        // file; the protective one drops the whole table.
        put(&f, b"[host]\nprotection = \"PL1\"\n", 0o644);
        assert_eq!(
            load(s(&d), "pezate.toml", me(), my_gid()).unwrap_err().code,
            "bad_toml"
        );
        let (p, found) = load_dropping_replaced(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(p.host.protection_level, Declaration::NotDeclared);
        assert_eq!(found, ["host"]);
    }

    /// An approval setting this version does not support is refused by
    /// `load` and dropped by the protective loader, with the reason
    /// `not_supported`, not `replaced_key`; a replaced key keeps its own.
    #[test]
    fn load_dropping_replaced_names_each_reason() {
        let d = tmp("not-supported");
        let f = d.join("pezate.toml");
        let text = "[approval]\nmode = \"dry-run\"\n\
                    [snapshot]\nconfig = \"sys\"\nallow_without_snapshot = true\n";
        put(&f, text.as_bytes(), 0o644);
        assert_eq!(
            load(s(&d), "pezate.toml", me(), my_gid()).unwrap_err().code,
            pezate_config::REPLACED_KEY
        );
        let (c, found) = load_dropping_replaced(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(c.snapshot.config, "sys");
        assert_eq!(c.approval.mode, pezate_config::Mode::Manual);
        assert_eq!(found, ["snapshot.allow_without_snapshot", "approval.mode"]);
        let reasons: Vec<&str> = found
            .iter()
            .map(|f| pezate_config::dropped_reason(f))
            .collect();
        assert_eq!(
            reasons,
            [pezate_config::REPLACED_KEY, pezate_config::NOT_SUPPORTED]
        );
        put(&f, b"[approval]\nmode = \"dry-run\"\n", 0o644);
        assert_eq!(
            load(s(&d), "pezate.toml", me(), my_gid()).unwrap_err(),
            ConfigFileError {
                code: pezate_config::NOT_SUPPORTED,
                field: Some("approval.mode"),
            }
        );
        let (_, found) = load_dropping_replaced(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(found, ["approval.mode"]);
        assert_eq!(
            pezate_config::dropped_reason(found[0]),
            pezate_config::NOT_SUPPORTED
        );
    }

    /// The loader of the protective components drops a replaced key and
    /// reports it, with every check of `load` and every other parse error.
    #[test]
    fn load_dropping_replaced_skips_only_replaced_keys() {
        let d = tmp("replaced");
        let f = d.join("pezate.toml");
        let old = "[snapshot]\nconfig = \"sys\"\nallow_without_snapshot = true\n";
        put(&f, old.as_bytes(), 0o644);
        assert_eq!(
            load(s(&d), "pezate.toml", me(), my_gid()).unwrap_err(),
            ConfigFileError {
                code: pezate_config::REPLACED_KEY,
                field: Some("snapshot.allow_without_snapshot"),
            }
        );
        let (c, found) = load_dropping_replaced(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(c.snapshot.config, "sys");
        assert_eq!(c.snapshot.backend, pezate_config::SnapshotBackend::Snapper);
        assert_eq!(found, ["snapshot.allow_without_snapshot"]);
        // Without a replaced key: as `load`, nothing reported.
        put(&f, GOOD.as_bytes(), 0o644);
        let (c, found) = load_dropping_replaced(s(&d), "pezate.toml", me(), my_gid()).unwrap();
        assert_eq!(c, load(s(&d), "pezate.toml", me(), my_gid()).unwrap());
        assert!(found.is_empty());
        // Every check of the file still applies.
        put(&f, old.as_bytes(), 0o644);
        let ld = |name: &str, group: u32| code(load_dropping_replaced(s(&d), name, me(), group));
        assert_eq!(
            ld("pezate.toml", my_gid().wrapping_add(1)),
            CONFIG_WRONG_GROUP
        );
        assert_eq!(ld("../pezate.toml", my_gid()), "bad_name");
        assert_eq!(ld("missing.toml", my_gid()), "not_found");
        for (mode, want) in [
            (0o640, CONFIG_NOT_WORLD_READABLE),
            (0o666, "writable_by_others"),
        ] {
            chmod(&f, mode);
            assert_eq!(ld("pezate.toml", my_gid()), want, "{mode:o}");
        }
        chmod(&f, 0o644);
        symlink(&f, d.join("link.toml")).unwrap();
        assert!(load_dropping_replaced(s(&d), "link.toml", me(), my_gid()).is_err());
        put(
            &d.join("big.toml"),
            &vec![b'#'; pezate_config::MAX_BYTES + 1],
            0o644,
        );
        assert!(load_dropping_replaced(s(&d), "big.toml", me(), my_gid()).is_err());
        // Other parse errors stay errors.
        put(
            &f,
            b"[snapshot]\nallow_without_snapshot = true\nconfig = \".x\"\n",
            0o644,
        );
        assert_eq!(
            load_dropping_replaced(s(&d), "pezate.toml", me(), my_gid()).unwrap_err(),
            ConfigFileError {
                code: "bad_snapshot_config",
                field: Some("snapshot.config"),
            }
        );
        put(&f, SECRET.as_bytes(), 0o644);
        assert_eq!(ld("pezate.toml", my_gid()), pezate_config::SECRET_IN_CONFIG);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_group_must_be_the_given_one() {
        let d = tmp("group");
        put(&d.join("pezate.toml"), GOOD.as_bytes(), 0o644);
        let g = my_gid();
        assert!(load(s(&d), "pezate.toml", me(), g).is_ok());
        // Any other group (in production: anything but root's) is
        // refused, even for a file every user can read.
        for other in [g.wrapping_add(1), g ^ 1] {
            assert_eq!(
                code(load(s(&d), "pezate.toml", me(), other)),
                "config_wrong_group",
                "{other}"
            );
        }
        // Tests cannot create files of group 0 unless they run as it; in
        // production the group is 0, so a file of this test's group fails.
        if g != 0 {
            assert_eq!(
                code(load(s(&d), "pezate.toml", me(), 0)),
                CONFIG_WRONG_GROUP
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `base/a/b` with modes 0755, as a stand-in for `/etc/pezate/x/y`.
    fn trust_tree(tag: &str) -> (TmpDir, PathBuf) {
        let d = tmp(tag);
        let base = d.join("pezate");
        let leaf = base.join("a/b");
        std::fs::create_dir_all(&leaf).unwrap();
        for p in [&base, &base.join("a"), &leaf] {
            chmod(p, 0o755);
        }
        (d, base)
    }

    #[test]
    fn trust_dir_and_file() {
        let (d, base) = trust_tree("trust");
        let b = s(&base);
        let leaf = format!("{b}/a/b");
        open_trust_dir_in(b, &leaf, me()).unwrap();
        open_trust_dir_in(b, &format!("{leaf}/"), me()).unwrap();
        put(&base.join("a/ca.pem"), b"pem", 0o644);
        assert_eq!(
            read_trust_file_in(b, &format!("{b}/a/ca.pem"), me()).unwrap(),
            b"pem"
        );
        // The directory descriptor is the checked directory, usable as is.
        let fd = open_trust_dir_in(b, &format!("{b}/a"), me()).unwrap();
        let (cafd, _) = open_file_in(&fd, "ca.pem", me()).unwrap();
        assert_eq!(read_limited(cafd, 3, 3).unwrap(), b"pem");
        // A CA bundle larger than a trust-directory entry is accepted up
        // to MAX_CA_FILE; one byte more is refused.
        let bundle = base.join("a/bundle.pem");
        put(&bundle, b"", 0o644);
        let set = |n: u64| {
            std::fs::OpenOptions::new()
                .write(true)
                .open(&bundle)
                .unwrap()
                .set_len(n)
                .unwrap()
        };
        set(MAX_CA_FILE);
        let bp = format!("{b}/a/bundle.pem");
        assert_eq!(
            read_trust_file_in(b, &bp, me()).unwrap().len() as u64,
            MAX_CA_FILE
        );
        set(MAX_CA_FILE + 1);
        assert_eq!(code(read_trust_file_in(b, &bp, me())), "too_large");
        chmod(&bundle, 0o664);
        assert_eq!(code(read_trust_file_in(b, &bp, me())), "writable_by_others");
        // Wrong types.
        assert_eq!(code(read_trust_file_in(b, &leaf, me())), "not_regular");
        assert_eq!(
            code(open_trust_dir_in(b, &format!("{b}/a/ca.pem"), me())),
            "not_directory"
        );
        // Not strictly below the base.
        assert_eq!(code(open_trust_dir_in(b, b, me())), "outside_base");
        assert_eq!(code(open_trust_dir_in(b, s(&d), me())), "outside_base");
        assert_eq!(
            code(open_trust_dir_in(b, &format!("{b}x/a"), me())),
            "outside_base"
        );
        assert_eq!(
            code(open_trust_dir_in(b, &format!("{b}/a/../a"), me())),
            "bad_path"
        );
        // Wrong owner.
        assert_eq!(
            code(open_trust_dir_in(b, &leaf, me().wrapping_add(1))),
            "wrong_owner"
        );
        // A group-writable directory in the middle, then at the base.
        chmod(&base.join("a"), 0o775);
        assert_eq!(
            code(open_trust_dir_in(b, &leaf, me())),
            "writable_by_others"
        );
        chmod(&base.join("a"), 0o755);
        chmod(&base, 0o757);
        assert_eq!(
            code(open_trust_dir_in(b, &leaf, me())),
            "writable_by_others"
        );
        chmod(&base, 0o755);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn trust_links_are_refused() {
        let (d, base) = trust_tree("tlinks");
        let b = s(&base);
        // Like /etc/pezate/signers.d -> /srv/keys: a link at the leaf.
        let keys = d.join("keys");
        std::fs::create_dir(&keys).unwrap();
        chmod(&keys, 0o755);
        symlink(&keys, base.join("signers.d")).unwrap();
        assert_eq!(
            code(open_trust_dir_in(b, &format!("{b}/signers.d"), me())),
            "link_in_path"
        );
        assert_eq!(
            code(list_trust_dir_in(b, &format!("{b}/signers.d"), me())),
            "link_in_path"
        );
        // A link in the middle.
        symlink(base.join("a"), base.join("m")).unwrap();
        assert_eq!(
            code(open_trust_dir_in(b, &format!("{b}/m/b"), me())),
            "link_in_path"
        );
        // A link to a file.
        put(&keys.join("ca.pem"), b"pem", 0o644);
        symlink(keys.join("ca.pem"), base.join("ca.pem")).unwrap();
        assert_eq!(
            code(read_trust_file_in(b, &format!("{b}/ca.pem"), me())),
            "link_in_path"
        );
        // A link above the base.
        symlink(&d, keys.join("up")).unwrap();
        assert_eq!(
            code(open_trust_dir_in(
                s(&keys.join("up/pezate")),
                &format!("{}/a", s(&keys.join("up/pezate"))),
                me()
            )),
            "link_in_path"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn list_trust_dir_reads_and_refuses() {
        let (d, base) = trust_tree("list");
        let b = s(&base);
        let leaf = base.join("a/b");
        let lp = format!("{b}/a/b");
        assert!(list_trust_dir_in(b, &lp, me()).unwrap().is_empty());
        put(&leaf.join("k2.pub"), b"two", 0o644);
        put(&leaf.join("k1.pub"), b"one", 0o600);
        let got = list_trust_dir_in(b, &lp, me()).unwrap();
        assert_eq!(
            got,
            vec![
                ("k1.pub".to_string(), b"one".to_vec()),
                ("k2.pub".to_string(), b"two".to_vec())
            ]
        );
        // A writable entry.
        chmod(&leaf.join("k2.pub"), 0o664);
        assert_eq!(code(list_trust_dir_in(b, &lp, me())), "writable_by_others");
        chmod(&leaf.join("k2.pub"), 0o644);
        // A symlinked entry.
        symlink(leaf.join("k1.pub"), leaf.join("k3.pub")).unwrap();
        assert_eq!(code(list_trust_dir_in(b, &lp, me())), "link_in_path");
        std::fs::remove_file(leaf.join("k3.pub")).unwrap();
        // A subdirectory.
        std::fs::create_dir(leaf.join("sub")).unwrap();
        chmod(&leaf.join("sub"), 0o755);
        assert_eq!(code(list_trust_dir_in(b, &lp, me())), "not_regular");
        std::fs::remove_dir(leaf.join("sub")).unwrap();
        // A bad name.
        put(&leaf.join("k 4.pub"), b"x", 0o644);
        assert_eq!(code(list_trust_dir_in(b, &lp, me())), "bad_entry_name");
        std::fs::remove_file(leaf.join("k 4.pub")).unwrap();
        // A too large file.
        put(&leaf.join("big"), b"", 0o644);
        std::fs::OpenOptions::new()
            .write(true)
            .open(leaf.join("big"))
            .unwrap()
            .set_len(MAX_TRUST_FILE + 1)
            .unwrap();
        assert_eq!(code(list_trust_dir_in(b, &lp, me())), "too_large");
        std::fs::remove_file(leaf.join("big")).unwrap();
        assert_eq!(list_trust_dir_in(b, &lp, me()).unwrap().len(), 2);
        // Too many entries.
        // Exactly the limit (two keys and the rest) is accepted.
        for i in 0..MAX_TRUST_ENTRIES - 2 {
            put(&leaf.join(format!("n{i}")), b"x", 0o644);
        }
        assert_eq!(
            list_trust_dir_in(b, &lp, me()).unwrap().len(),
            MAX_TRUST_ENTRIES
        );
        put(&leaf.join("last"), b"x", 0o644);
        assert_eq!(code(list_trust_dir_in(b, &lp, me())), "too_many_entries");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn production_paths_are_below_config_dir() {
        assert_eq!(code(open_trust_dir("/srv/keys", me())), "outside_base");
        assert_eq!(code(read_trust_file("/etc/pezate", me())), "outside_base");
        assert_eq!(code(list_trust_dir("relative", me())), "bad_path");
    }
}

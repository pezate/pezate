// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the configuration and the webhook's secret files from disk
//! (feature `secret-files`), for the notifier and `pezate-config-apply`.
//!
//! The same rules as the executor's reader (`pezate-exec-host`'s
//! `config_file`), which this crate cannot use (it links D-Bus):
//!
//! - every path is configured strictly below `/etc/pezate/`
//!   ([`CONFIG_DIR`]) and is resolved below `base`, which stands for that
//!   directory (`/etc/pezate` in production, a temporary directory in
//!   tests);
//! - `base` is opened from `/` with `openat2` and
//!   `RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS`, then every component
//!   below it with `RESOLVE_BENEATH` as well, through the descriptor of the
//!   directory above; no link is followed anywhere. Where `openat2`
//!   answers `ENOSYS` (an old kernel, or systemd's `RestrictSUIDSGID=yes`
//!   filter), [`pezate_safe_open`] walks the path one component at a time
//!   with the same checks; there is no fallback that follows links;
//! - `base` and every directory below it must belong to `owner` (root) and
//!   not be writable by group or others;
//! - the file must be a regular file of `owner`, checked on the opened
//!   descriptor, at most `max` bytes (from `fstat` and again after
//!   reading); a secret file must also pass
//!   [`crate::webhook::check_secret_meta`] (mode 0640 or stricter, group
//!   exactly the notifier's).
//!
//! Errors are stable codes only, never file contents.

use std::io::Read;
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

use crate::webhook::{self, Webhook};
use crate::{Error, Notify};

/// The directory every configured path must be strictly below.
pub const CONFIG_DIR: &str = "/etc/pezate/";
/// The directory the paths are resolved in, in production.
pub const BASE: &str = "/etc/pezate";
/// The group file, in production.
pub const GROUP_FILE: &str = "/etc/group";
/// Largest group file read.
pub const MAX_GROUP_BYTES: u64 = 1024 * 1024;

/// What the file itself must satisfy besides being a regular file of the
/// owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Not writable by group or others (the configuration).
    Plain,
    /// A secret: [`webhook::check_secret_meta`] with this group.
    Secret {
        /// The gid of [`webhook::NOTIFY_GROUP`].
        group: u32,
    },
}

pub(crate) const NO_LINKS: ResolveFlags =
    ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS);
pub(crate) const BELOW: ResolveFlags = NO_LINKS.union(ResolveFlags::BENEATH);

pub(crate) fn from_errno(e: Errno) -> &'static str {
    match e {
        Errno::NOSYS => "openat2_unavailable",
        Errno::LOOP | Errno::XDEV => "link_in_path",
        Errno::NOENT => "not_found",
        Errno::NOTDIR => "not_directory",
        Errno::ACCESS | Errno::PERM => "permission",
        _ => "io",
    }
}

/// One component: `[A-Za-z0-9._-]`, not `.` or `..`, at most 255 bytes.
pub(crate) fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

pub(crate) fn check_dir(st: &rfs::Stat, owner: u32) -> Result<(), &'static str> {
    if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
        return Err("not_directory");
    }
    if st.st_uid != owner {
        return Err("wrong_owner");
    }
    if st.st_mode & 0o022 != 0 {
        return Err("writable_by_others");
    }
    Ok(())
}

/// Read the file configured at `path` (strictly below [`CONFIG_DIR`]),
/// resolved below `base`, by the rules of the module documentation.
pub fn read_in(
    base: &str,
    path: &str,
    owner: u32,
    rule: Rule,
    max: u64,
) -> Result<Vec<u8>, &'static str> {
    let rel = path.strip_prefix(CONFIG_DIR).ok_or("bad_path")?;
    let parts: Vec<&str> = rel.split('/').collect();
    if !parts.iter().all(|p| is_name(p)) {
        return Err("bad_path");
    }
    let base_rel = base.strip_prefix('/').ok_or("bad_path")?;
    let base_rel = base_rel.strip_suffix('/').unwrap_or(base_rel);
    if !base_rel.is_empty() && !base_rel.split('/').all(is_name) {
        return Err("bad_path");
    }
    let root = rfs::open(
        "/",
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(from_errno)?;
    let mut cur: OwnedFd = pezate_safe_open::openat2(
        &root,
        if base_rel.is_empty() { "." } else { base_rel },
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        NO_LINKS,
    )
    .map_err(from_errno)?;
    check_dir(&rfs::fstat(&cur).map_err(from_errno)?, owner)?;
    let (leaf, between) = parts.split_last().ok_or("bad_path")?;
    for comp in between {
        // O_DIRECTORY without O_NOFOLLOW: RESOLVE_NO_SYMLINKS refuses a
        // link as ELOOP (O_NOFOLLOW would make it ENOTDIR).
        let fd = pezate_safe_open::openat2(
            &cur,
            *comp,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            BELOW,
        )
        .map_err(from_errno)?;
        check_dir(&rfs::fstat(&fd).map_err(from_errno)?, owner)?;
        cur = fd;
    }
    let fd = pezate_safe_open::openat2(
        &cur,
        *leaf,
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        BELOW,
    )
    .map_err(from_errno)?;
    let st = rfs::fstat(&fd).map_err(from_errno)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("not_regular");
    }
    match rule {
        Rule::Plain => {
            if st.st_uid != owner {
                return Err("wrong_owner");
            }
            if st.st_mode & 0o022 != 0 {
                return Err("writable_by_others");
            }
        }
        Rule::Secret { group } => {
            webhook::check_secret_meta(st.st_uid, st.st_gid, st.st_mode, owner, group)?;
        }
    }
    if u64::try_from(st.st_size).map_or(true, |n| n > max) {
        return Err("too_large");
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "io")?;
    if buf.len() as u64 > max {
        return Err("too_large");
    }
    Ok(buf)
}

/// The gid of `name` in the group file at `path` (at most
/// [`MAX_GROUP_BYTES`] read), if any.
pub fn group_gid(path: &Path, name: &str) -> Option<u32> {
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(MAX_GROUP_BYTES).read_to_string(&mut text).ok()?;
    webhook::gid_of(&text, name)
}

/// Read and check the webhook of `n` (which must have `webhook = true`
/// to be useful; this does not look at the switch): the URL file, then
/// the key file, each with [`Rule::Secret`] and the gid `group` of
/// [`webhook::NOTIFY_GROUP`] (`None` when that group does not exist:
/// `no_notify_group`).
///
/// `Err` holds the code and the field of the file it is about
/// (`notify.webhook_url_file` or `notify.webhook_key_file`): a code of
/// [`read_in`], of [`webhook::parse_url`] or of [`webhook::parse_key`]
/// (`notify_key_too_short` among them).
pub fn load_webhook(
    n: &Notify,
    base: &str,
    owner: u32,
    group: Option<u32>,
) -> Result<Webhook, Error> {
    const URL: &str = "notify.webhook_url_file";
    const KEY: &str = "notify.webhook_key_file";
    let group = group.ok_or(Error::new("no_notify_group"))?;
    let rule = Rule::Secret { group };
    let url_bytes = read_in(
        base,
        &n.webhook_url_file,
        owner,
        rule,
        webhook::MAX_URL_FILE_BYTES,
    )
    .map_err(|c| Error::at(c, URL))?;
    let url = webhook::parse_url(&url_bytes, &n.allowed_hosts, n.allow_private)
        .map_err(|c| Error::at(c, URL))?;
    let key_bytes = read_in(
        base,
        &n.webhook_key_file,
        owner,
        rule,
        webhook::MAX_KEY_FILE_BYTES,
    )
    .map_err(|c| Error::at(c, KEY))?;
    let key = webhook::parse_key(&key_bytes).map_err(|c| Error::at(c, KEY))?;
    Ok(Webhook { url, key })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic)]
    use super::*;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);
    const URL_TEXT: &str = "https://hooks.example.org/services/x\n";

    struct Env {
        base: PathBuf,
        uid: u32,
        gid: u32,
    }

    impl Drop for Env {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.base);
        }
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `base` stands for /etc/pezate, with notify.d (0750) and both files
    /// (0640) of the test's own uid and gid.
    fn env() -> Env {
        let base = std::env::temp_dir().join(format!(
            "pezate-secret-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("notify.d")).unwrap();
        chmod(&base, 0o755);
        chmod(&base.join("notify.d"), 0o750);
        let m = std::fs::metadata("/proc/self").unwrap();
        let e = Env {
            base,
            uid: m.uid(),
            gid: m.gid(),
        };
        e.put("notify.d/webhook.url", URL_TEXT, 0o640);
        e.put("notify.d/webhook.key", &"ab".repeat(32), 0o640);
        e
    }

    impl Env {
        fn put(&self, rel: &str, text: &str, mode: u32) {
            let p = self.base.join(rel);
            let _ = std::fs::remove_file(&p);
            std::fs::write(&p, text).unwrap();
            chmod(&p, mode);
        }

        fn base(&self) -> &str {
            self.base.to_str().unwrap()
        }

        fn notify(&self) -> Notify {
            let cfg = crate::parse(
                b"[notify]\nwebhook = true\nallowed_hosts = [\"hooks.example.org\"]\n",
            )
            .unwrap();
            cfg.notify
        }

        fn load(&self, n: &Notify, owner: u32, group: Option<u32>) -> Result<Webhook, Error> {
            load_webhook(n, self.base(), owner, group)
        }

        fn ok(&self) -> Result<Webhook, Error> {
            self.load(&self.notify(), self.uid, Some(self.gid))
        }
    }

    const U: &str = "notify.webhook_url_file";
    const K: &str = "notify.webhook_key_file";

    #[test]
    fn a_good_setup() {
        let e = env();
        let w = e.ok().unwrap();
        assert_eq!(w.url.host, webhook::Host::Name("hooks.example.org".into()));
        assert_eq!(w.url.target, "/services/x");
        assert_eq!(w.key.bytes(), &[0xab; 32]);
        for mode in [0o600, 0o440, 0o400] {
            e.put("notify.d/webhook.key", &"ab".repeat(32), mode);
            assert!(e.ok().is_ok(), "{mode:o}");
        }
    }

    #[test]
    fn mode_owner_and_group() {
        let e = env();
        for mode in [0o644, 0o660, 0o641, 0o740, 0o4640] {
            e.put("notify.d/webhook.url", URL_TEXT, mode);
            assert_eq!(
                e.ok().unwrap_err(),
                Error::at("secret_file_too_open", U),
                "{mode:o}"
            );
        }
        e.put("notify.d/webhook.url", URL_TEXT, 0o640);
        e.put("notify.d/webhook.key", &"ab".repeat(32), 0o604);
        assert_eq!(e.ok().unwrap_err(), Error::at("secret_file_too_open", K));
        e.put("notify.d/webhook.key", &"ab".repeat(32), 0o640);
        // Another owner (the ids are faked: the files are ours).
        let n = e.notify();
        assert_eq!(
            e.load(&n, e.uid.wrapping_add(1), Some(e.gid)).unwrap_err(),
            // The base directory is checked first.
            Error::at("wrong_owner", U)
        );
        // Another group.
        assert_eq!(
            e.load(&n, e.uid, Some(e.gid.wrapping_add(1))).unwrap_err(),
            Error::at("secret_file_wrong_group", U)
        );
        assert_eq!(
            e.load(&n, e.uid, None).unwrap_err(),
            Error::new("no_notify_group")
        );
    }

    #[test]
    fn the_file_owner_is_checked_on_the_file() {
        // The directories are ours; only the rule on the file differs.
        let e = env();
        let p = format!("{CONFIG_DIR}notify.d/webhook.url");
        assert_eq!(
            read_in(e.base(), &p, e.uid, Rule::Secret { group: e.gid }, 4096).unwrap(),
            URL_TEXT.as_bytes()
        );
        assert_eq!(
            webhook::check_secret_meta(e.uid + 1, e.gid, 0o640, e.uid, e.gid),
            Err("wrong_owner")
        );
    }

    #[test]
    fn links_types_and_sizes() {
        let e = env();
        // A link as the file.
        std::fs::remove_file(e.base.join("notify.d/webhook.url")).unwrap();
        symlink(
            e.base.join("notify.d/webhook.key"),
            e.base.join("notify.d/webhook.url"),
        )
        .unwrap();
        assert_eq!(e.ok().unwrap_err(), Error::at("link_in_path", U));
        std::fs::remove_file(e.base.join("notify.d/webhook.url")).unwrap();
        // Missing.
        assert_eq!(e.ok().unwrap_err(), Error::at("not_found", U));
        // A directory.
        std::fs::create_dir(e.base.join("notify.d/webhook.url")).unwrap();
        chmod(&e.base.join("notify.d/webhook.url"), 0o750);
        assert_eq!(e.ok().unwrap_err(), Error::at("not_regular", U));
        std::fs::remove_dir(e.base.join("notify.d/webhook.url")).unwrap();
        e.put("notify.d/webhook.url", URL_TEXT, 0o640);
        // Too large.
        let big = format!("https://hooks.example.org/{}\n", "a".repeat(2100));
        e.put("notify.d/webhook.url", &big, 0o640);
        assert_eq!(e.ok().unwrap_err(), Error::at("too_large", U));
        e.put("notify.d/webhook.url", URL_TEXT, 0o640);
        e.put("notify.d/webhook.key", &"ab".repeat(200), 0o640);
        assert_eq!(e.ok().unwrap_err(), Error::at("too_large", K));
        // A directory writable by its group.
        e.put("notify.d/webhook.key", &"ab".repeat(32), 0o640);
        chmod(&e.base.join("notify.d"), 0o770);
        assert_eq!(e.ok().unwrap_err(), Error::at("writable_by_others", U));
        chmod(&e.base.join("notify.d"), 0o750);
        // A link as a directory.
        std::fs::rename(e.base.join("notify.d"), e.base.join("real.d")).unwrap();
        symlink(e.base.join("real.d"), e.base.join("notify.d")).unwrap();
        assert_eq!(e.ok().unwrap_err(), Error::at("link_in_path", U));
    }

    #[test]
    fn contents_are_checked() {
        let e = env();
        e.put("notify.d/webhook.key", &"ab".repeat(31), 0o640);
        assert_eq!(e.ok().unwrap_err(), Error::at("notify_key_too_short", K));
        e.put("notify.d/webhook.key", &"ab".repeat(32), 0o640);
        for (url, code) in [
            ("http://hooks.example.org/\n", "notify_url_not_https"),
            ("https://evil.example.org/\n", "notify_host_not_allowed"),
            ("https://hooks.example.org:8443/\n", "notify_url_port"),
            ("https://u@hooks.example.org/\n", "notify_url_userinfo"),
            ("https://10.0.0.1/\n", "notify_url_ip_literal"),
        ] {
            e.put("notify.d/webhook.url", url, 0o640);
            assert_eq!(e.ok().unwrap_err(), Error::at(code, U), "{url}");
        }
    }

    #[test]
    fn paths_must_be_below_the_config_dir() {
        let e = env();
        for bad in [
            "/etc/pezatex/a",
            "/etc/pezate/../a",
            "/etc/pezate/a//b",
            "/tmp/a",
        ] {
            assert_eq!(
                read_in(e.base(), bad, e.uid, Rule::Plain, 10).unwrap_err(),
                "bad_path",
                "{bad}"
            );
        }
    }

    #[test]
    fn the_group_file() {
        let e = env();
        let p = e.base.join("group");
        std::fs::write(&p, "root:x:0:\npezate-notify:x:991:\n").unwrap();
        assert_eq!(group_gid(&p, "pezate-notify"), Some(991));
        assert_eq!(group_gid(&p, "pezate"), None);
        assert_eq!(group_gid(&e.base.join("none"), "pezate-notify"), None);
    }
}

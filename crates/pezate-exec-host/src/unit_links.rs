// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What a package update changed under the systemd unit directories in
//! `/etc`, measured before and after the apply.
//!
//! A package's maintainer scripts (`postinst`, `%post`) run as root, so
//! the `systemctl enable`, `mask` or `daemon-reload` they call are outside
//! the polkit rules that limit the executor. Enabling and masking leave
//! links (`*.wants/`, `*.requires/`, aliases, links to `/dev/null`) and
//! drop-ins are files; this module lists them before and after, and the
//! difference goes to the audit log. A `daemon-reload` leaves nothing on
//! disk and is not seen here.
//!
//! The walk never follows a link, reads at most [`MAX_FILE`] bytes of a
//! file (to hash it), goes at most [`MAX_DEPTH`] directories down and
//! stops at [`MAX_ENTRIES`] entries (`unit_links_too_many`). Names and
//! link targets are kept as printable ASCII, other bytes escaped as
//! `\xNN`, since they go to the audit log.

use std::collections::BTreeMap;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The directories walked in production.
pub const UNIT_DIRS: &[&str] = &["/etc/systemd/system", "/etc/systemd/user"];
/// Most entries walked in all.
pub const MAX_ENTRIES: usize = 20_000;
/// Deepest directory walked below a root.
pub const MAX_DEPTH: usize = 6;
/// Most bytes of a file hashed; a larger file is recorded by size.
pub const MAX_FILE: u64 = 1024 * 1024;
/// Most changes kept for the audit log; the total is kept too.
pub const MAX_REPORTED: usize = 32;

/// What is at one path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Entry {
    /// A symbolic link, with its target (escaped).
    Link(String),
    /// A regular file, by `sha256:<hex>`, or `size:<n>` above [`MAX_FILE`].
    File(String),
    /// A directory.
    Dir,
    /// Anything else (a socket, a device).
    Other,
}

impl Entry {
    /// How the entry is shown: `link:<target>`, `file:<hash>`, `dir`,
    /// `other`.
    pub fn describe(&self) -> String {
        match self {
            Entry::Link(t) => format!("link:{t}"),
            Entry::File(h) => format!("file:{h}"),
            Entry::Dir => "dir".to_string(),
            Entry::Other => "other".to_string(),
        }
    }
}

/// Every entry under the walked directories, by path (escaped).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Tree {
    /// The entries.
    pub entries: BTreeMap<String, Entry>,
}

/// Why the walk failed. Stable codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinksError {
    /// Stable code.
    pub code: &'static str,
}

fn no(code: &'static str) -> LinksError {
    LinksError { code }
}

/// Bytes as printable ASCII; `\` and anything else as `\xNN`.
pub fn escape(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x20..0x7f).contains(&b) && b != b'\\' {
            s.push(char::from(b));
        } else {
            s.push_str(&format!("\\x{b:02x}"));
        }
    }
    s
}

/// Walk `roots`. A root that does not exist is skipped; one that is not a
/// real directory (a link, a file) is `unit_dir_not_directory`.
pub fn scan(roots: &[PathBuf]) -> Result<Tree, LinksError> {
    let mut tree = Tree::default();
    for root in roots {
        match std::fs::symlink_metadata(root) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => return Err(no("unit_dir_not_directory")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return Err(no("unit_dir_unreadable")),
        }
        walk(root, 0, &mut tree)?;
    }
    Ok(tree)
}

fn walk(dir: &Path, depth: usize, tree: &mut Tree) -> Result<(), LinksError> {
    let rd = std::fs::read_dir(dir).map_err(|_| no("unit_dir_unreadable"))?;
    let mut subdirs = Vec::new();
    for ent in rd {
        let ent = ent.map_err(|_| no("unit_dir_unreadable"))?;
        if tree.entries.len() >= MAX_ENTRIES {
            return Err(no("unit_links_too_many"));
        }
        let path = ent.path();
        let key = escape(path.as_os_str().as_bytes());
        // `DirEntry::file_type` does not follow links.
        let ft = ent.file_type().map_err(|_| no("unit_dir_unreadable"))?;
        let entry = if ft.is_symlink() {
            let t = std::fs::read_link(&path).map_err(|_| no("unit_dir_unreadable"))?;
            Entry::Link(escape(t.as_os_str().as_bytes()))
        } else if ft.is_dir() {
            subdirs.push(path);
            Entry::Dir
        } else if ft.is_file() {
            Entry::File(file_hash(&path)?)
        } else {
            Entry::Other
        };
        tree.entries.insert(key, entry);
    }
    for d in subdirs {
        if depth + 1 > MAX_DEPTH {
            return Err(no("unit_links_too_deep"));
        }
        walk(&d, depth + 1, tree)?;
    }
    Ok(())
}

fn file_hash(path: &Path) -> Result<String, LinksError> {
    use rustix::fs::{FileType, Mode, OFlags};
    // Not through a link, never blocking on a FIFO swapped in.
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|_| no("unit_dir_unreadable"))?;
    let st = rustix::fs::fstat(&fd).map_err(|_| no("unit_dir_unreadable"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Ok("not-regular".to_string());
    }
    let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if size > MAX_FILE {
        return Ok(format!("size:{size}"));
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(MAX_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|_| no("unit_dir_unreadable"))?;
    if buf.len() as u64 > MAX_FILE {
        return Ok(format!("size:{}", buf.len()));
    }
    Ok(pezate_plan_model::hash_bytes(&buf))
}

/// How a path changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChangeKind {
    /// Not there before.
    Added,
    /// Gone after.
    Removed,
    /// There before and after, different.
    Changed,
}

impl ChangeKind {
    /// The name in the audit log.
    pub fn as_str(self) -> &'static str {
        match self {
            ChangeKind::Added => "added",
            ChangeKind::Removed => "removed",
            ChangeKind::Changed => "changed",
        }
    }
}

/// One path that differs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LinkChange {
    /// The path (escaped).
    pub path: String,
    /// How it changed.
    pub kind: ChangeKind,
    /// What it means for systemd, by the place and the entry
    /// ([`meaning`]).
    pub what: &'static str,
    /// Before ([`Entry::describe`]), when there was something.
    pub before: Option<String>,
    /// After, when there is something.
    pub after: Option<String>,
}

/// What an entry at `path` means for systemd: `enablement` (a link in a
/// `.wants`, `.requires` or `.upholds` directory), `mask` (a link to
/// `/dev/null`), `alias` (another link to a unit), `dropin` (in a `.d`
/// directory), `unit` (a file at the top), `dir`, or `other`.
pub fn meaning(path: &str, entry: &Entry) -> &'static str {
    let parent = path.rsplit_once('/').map_or("", |(p, _)| p);
    let in_dir = |suffix: &str| parent.ends_with(suffix);
    match entry {
        Entry::Link(t) if t == "/dev/null" => "mask",
        Entry::Link(_) if in_dir(".wants") || in_dir(".requires") || in_dir(".upholds") => {
            "enablement"
        }
        Entry::Link(_) if in_dir(".d") => "dropin",
        Entry::Link(_) => "alias",
        Entry::File(_) if in_dir(".d") => "dropin",
        Entry::File(_) => "unit",
        Entry::Dir => "dir",
        Entry::Other => "other",
    }
}

/// Every path that differs between `before` and `after`, sorted by path.
pub fn diff(before: &Tree, after: &Tree) -> Vec<LinkChange> {
    let mut out = Vec::new();
    for (path, b) in &before.entries {
        match after.entries.get(path) {
            None => out.push(LinkChange {
                path: path.clone(),
                kind: ChangeKind::Removed,
                what: meaning(path, b),
                before: Some(b.describe()),
                after: None,
            }),
            Some(a) if a != b => out.push(LinkChange {
                path: path.clone(),
                kind: ChangeKind::Changed,
                what: meaning(path, a),
                before: Some(b.describe()),
                after: Some(a.describe()),
            }),
            Some(_) => {}
        }
    }
    for (path, a) in &after.entries {
        if !before.entries.contains_key(path) {
            out.push(LinkChange {
                path: path.clone(),
                kind: ChangeKind::Added,
                what: meaning(path, a),
                before: None,
                after: Some(a.describe()),
            });
        }
    }
    out.sort();
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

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

    fn tmp(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!("pezate-links-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        TmpDir(d)
    }

    #[test]
    fn enable_mask_and_dropin_are_seen() {
        let d = tmp("seen");
        let sys = d.join("system");
        std::fs::create_dir_all(sys.join("multi-user.target.wants")).unwrap();
        symlink(
            "/usr/lib/systemd/system/ssh.service",
            sys.join("multi-user.target.wants/ssh.service"),
        )
        .unwrap();
        std::fs::write(sys.join("old.service"), b"[Unit]\n").unwrap();
        let roots = vec![sys.clone(), d.join("absent")];
        let before = scan(&roots).unwrap();
        assert_eq!(diff(&before, &scan(&roots).unwrap()), vec![]);

        // What a postinst could do as root.
        symlink(
            "/usr/lib/systemd/system/evil.service",
            sys.join("multi-user.target.wants/evil.service"),
        )
        .unwrap();
        symlink("/dev/null", sys.join("apparmor.service")).unwrap();
        std::fs::create_dir_all(sys.join("nginx.service.d")).unwrap();
        std::fs::write(sys.join("nginx.service.d/override.conf"), b"[Service]\n").unwrap();
        std::fs::write(sys.join("old.service"), b"[Unit]\nchanged\n").unwrap();
        std::fs::remove_file(sys.join("multi-user.target.wants/ssh.service")).unwrap();

        let after = scan(&roots).unwrap();
        let ch = diff(&before, &after);
        let s = |p: &str| sys.join(p).to_str().unwrap().to_string();
        let got: Vec<(String, &str, &str)> = ch
            .iter()
            .map(|c| (c.path.clone(), c.kind.as_str(), c.what))
            .collect();
        assert_eq!(
            got,
            vec![
                (s("apparmor.service"), "added", "mask"),
                (
                    s("multi-user.target.wants/evil.service"),
                    "added",
                    "enablement"
                ),
                (
                    s("multi-user.target.wants/ssh.service"),
                    "removed",
                    "enablement"
                ),
                (s("nginx.service.d"), "added", "dir"),
                (s("nginx.service.d/override.conf"), "added", "dropin"),
                (s("old.service"), "changed", "unit"),
            ]
        );
        let evil = &ch[1];
        assert_eq!(evil.before, None);
        assert_eq!(
            evil.after.as_deref(),
            Some("link:/usr/lib/systemd/system/evil.service")
        );
        assert!(ch[5].before.as_deref().unwrap().starts_with("file:sha256:"));
    }

    #[test]
    fn links_are_not_followed_and_names_are_escaped() {
        let d = tmp("nofollow");
        let sys = d.join("system");
        std::fs::create_dir_all(&sys).unwrap();
        let outside = d.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("secret"), b"x").unwrap();
        // A link to a directory is recorded as a link, not walked.
        symlink(&outside, sys.join("linked.wants")).unwrap();
        let odd = std::ffi::OsStr::from_bytes(b"a\x1b[31m\\b.service");
        std::fs::write(sys.join(odd), b"").unwrap();
        let t = scan(std::slice::from_ref(&sys)).unwrap();
        assert_eq!(t.entries.len(), 2);
        assert!(t.entries.keys().all(|k| !k.contains("secret")));
        let key = format!("{}/a\\x1b[31m\\x5cb.service", sys.to_str().unwrap());
        assert!(t.entries.contains_key(&key), "{:?}", t.entries.keys());
        // A root that is a link is refused.
        let root_link = d.join("root-link");
        symlink(&sys, &root_link).unwrap();
        assert_eq!(
            scan(&[root_link]).unwrap_err().code,
            "unit_dir_not_directory"
        );
    }

    #[test]
    fn large_files_by_size_and_depth_limit() {
        let d = tmp("limits");
        let sys = d.join("system");
        std::fs::create_dir_all(&sys).unwrap();
        std::fs::write(sys.join("big.service"), vec![b'x'; MAX_FILE as usize + 1]).unwrap();
        let t = scan(std::slice::from_ref(&sys)).unwrap();
        let k = format!("{}/big.service", sys.to_str().unwrap());
        assert_eq!(t.entries[&k], Entry::File(format!("size:{}", MAX_FILE + 1)));
        let mut deep = sys.clone();
        for i in 0..=MAX_DEPTH + 1 {
            deep = deep.join(format!("d{i}"));
        }
        std::fs::create_dir_all(&deep).unwrap();
        assert_eq!(
            scan(std::slice::from_ref(&sys)).unwrap_err().code,
            "unit_links_too_deep"
        );
    }

    #[test]
    fn escape_rules() {
        assert_eq!(escape(b"ok.service"), "ok.service");
        assert_eq!(escape(b"a\\b"), "a\\x5cb");
        assert_eq!(escape(b"\n\x7f\xff"), "\\x0a\\x7f\\xff");
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A dpkg package's installed files against its `md5sums`.
//!
//! This is the one place that reads dpkg's `md5sums` and opens the
//! installed files to compare them. The executor (while resolving)
//! and the discovery scanner both call [`check_package`], so that
//! the two cannot drift apart.
//!
//! # Installed files against `md5sums`
//!
//! The files listed in `<dpkg_info>/<name>[:<arch>].md5sums`, except
//! configuration files (`conffiles`, which dpkg asks about itself), are
//! read and compared. A changed file is counted in `changed`; a missing
//! file and a file that cannot be read (or that is no longer a regular
//! file) are counted but do not change the verdict on their own. More than
//! [`Verify::max_files`] files, or more than the byte budget, gives
//! [`Verdict::Unknown`].
//!
//! A path is opened under the root without following any link, with one
//! exception: the merged-`/usr` links at the top ([`MERGED_USR`], such as
//! `/lib`) are resolved first, and only when the link reads exactly
//! `usr/<same name>`. The rest is opened with `openat2` and
//! `RESOLVE_NO_SYMLINKS`, or, where the kernel lacks `openat2` or a
//! sandbox refuses it (`ENOSYS`, `EPERM`), one component at a time with
//! `openat` and `O_NOFOLLOW` ([`pezate_safe_open::walk`]). A link anywhere
//! else in the path makes the file unreadable (counted), as does a link at
//! the last component. Files are opened with `O_NONBLOCK` so that a FIFO
//! does not block. The files opened by the walk are counted (`walked`), so
//! that a weaker kernel path is visible.
//!
//! # Configuration files
//!
//! The paths in `<dpkg_info>/<name>[:<arch>].conffiles` (Debian Policy,
//! the appendix on configuration files; deb-conffiles(5)) are counted and
//! the first few kept, so that the approval screen can say that the
//! upgrade may ask about, or replace, one of them. Only dpkg's list is
//! read: the configuration files themselves are not opened, and whether
//! one was edited is not measured.
//!
//! The comparison is a hint, not a proof: MD5, a database root can write,
//! and a check on the same machine.

use std::io::Read;
use std::path::{Path, PathBuf};

use pezate_pkgdb::apt;

/// Why a file was not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadErr {
    /// It does not exist (or a component is not a directory).
    Missing,
    /// Not a regular file, or owned by someone else, or writable by group
    /// or others, or reached through a link.
    Untrusted,
    /// Any other error.
    Unreadable,
    /// Larger than allowed.
    TooLarge,
}

fn open_nofollow(path: &Path) -> Result<std::fs::File, ReadErr> {
    rustix::fs::open(path, file_flags(), rustix::fs::Mode::empty())
        .map(std::fs::File::from)
        .map_err(open_err)
}

/// Read a file owned by `owner`, not writable by group or others, not
/// through a link at the last component, at most `max` bytes.
pub fn read_trusted(path: &Path, owner: u32, max: usize) -> Result<Vec<u8>, ReadErr> {
    use rustix::fs::FileType;
    let f = open_nofollow(path)?;
    let st = rustix::fs::fstat(&f).map_err(|_| ReadErr::Unreadable)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile
        || st.st_uid != owner
        || st.st_mode & 0o022 != 0
    {
        return Err(ReadErr::Untrusted);
    }
    let mut buf = Vec::new();
    f.take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ReadErr::Unreadable)?;
    if buf.len() > max {
        return Err(ReadErr::TooLarge);
    }
    Ok(buf)
}

/// Where to look and the limits of one check.
#[derive(Debug, Clone, Copy)]
pub struct Verify<'a> {
    /// `/var/lib/dpkg/info`.
    pub dpkg_info: &'a Path,
    /// Where the paths in `md5sums` are relative to: `/`.
    pub root: &'a Path,
    /// Owner of dpkg's files (root, 0, in production).
    pub owner: u32,
    /// Most files of one package compared.
    pub max_files: usize,
    /// Most changed paths kept in [`PackageFiles::first`].
    pub max_first: usize,
    /// Try `openat2` before the component walk (true in production;
    /// false forces the walk, for tests).
    pub use_openat2: bool,
}

/// The verdict of [`check_package`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every file that could be read matches.
    Unchanged,
    /// Some file differs.
    Changed,
    /// Not measured: no `md5sums` (and no file list), an `md5sums` that
    /// does not parse or is over the file limit, a climbing path, or over
    /// the byte budget.
    Unknown,
}

/// What comparing one package's installed files with `md5sums` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageFiles {
    /// The verdict.
    pub verdict: Verdict,
    /// Files whose content differs.
    pub changed: u32,
    /// Files that are gone.
    pub missing: u32,
    /// Files that could not be read, or that are no longer regular files.
    pub unreadable: u32,
    /// Files opened by the component walk.
    pub walked: u32,
    /// The first changed paths (absolute), at most [`Verify::max_first`].
    pub first: Vec<String>,
    /// Configuration files (`conffiles`) the package declares, counted
    /// from dpkg's list whatever the verdict. Only the list is read, never
    /// the configuration files themselves.
    pub conffiles: u32,
    /// The first of [`PackageFiles::conffiles`] (absolute, sorted), at
    /// most [`Verify::max_first`].
    pub conffiles_first: Vec<String>,
    /// Lines of dpkg's list that could not be read (not UTF-8, not in the
    /// form of deb-conffiles(5), or a path with whitespace, a control or
    /// an invisible character). Counted, never shown as paths.
    pub conffiles_unread: u32,
    /// dpkg's list is there but could not be read: over the size limit,
    /// not trusted (a link, another owner, writable by others) or a read
    /// error. Then [`PackageFiles::conffiles`] and
    /// [`PackageFiles::conffiles_unread`] are 0. A missing list is not
    /// unreadable: the package declares no configuration files.
    pub conffiles_unreadable: bool,
}

/// Compare one package's installed files with its `md5sums`. `budget` is
/// the bytes still allowed to be read; it is lowered by what is read, and
/// set to zero when it runs out.
pub fn check_package(v: &Verify<'_>, name: &str, arch: &str, budget: &mut u64) -> PackageFiles {
    let info = |ext: &str| -> [PathBuf; 2] {
        [
            v.dpkg_info.join(format!("{name}:{arch}.{ext}")),
            v.dpkg_info.join(format!("{name}.{ext}")),
        ]
    };
    let read_info = |ext: &str, max: usize| {
        let mut last = ReadErr::Missing;
        for p in info(ext) {
            match read_trusted(&p, v.owner, max) {
                Ok(b) => return Ok(b),
                Err(ReadErr::Missing) => {}
                Err(e) => last = e,
            }
        }
        Err(last)
    };
    // The list of configuration files is read first, so that it is
    // reported whatever the comparison finds.
    let apt::Conffiles {
        paths: conffiles,
        unread: conffiles_unread,
        unreadable: conffiles_unreadable,
    } = match read_info("conffiles", apt::MAX_SMALL) {
        Ok(b) => apt::read_conffiles(&b),
        Err(ReadErr::Missing) => apt::Conffiles::default(),
        Err(_) => apt::Conffiles {
            unreadable: true,
            ..apt::Conffiles::default()
        },
    };
    let conffiles_count = u32::try_from(conffiles.len()).unwrap_or(u32::MAX);
    let conffiles_first: Vec<String> = conffiles.iter().take(v.max_first).cloned().collect();
    let unknown = |changed, missing, unreadable, walked, first| PackageFiles {
        verdict: Verdict::Unknown,
        changed,
        missing,
        unreadable,
        walked,
        first,
        conffiles: conffiles_count,
        conffiles_first: conffiles_first.clone(),
        conffiles_unread,
        conffiles_unreadable,
    };
    let sums = match read_info("md5sums", apt::MAX_SMALL) {
        Ok(b) => b,
        // A package with no regular files has no md5sums, but its file
        // list is there.
        Err(ReadErr::Missing) if info("list").iter().any(|p| p.exists()) => {
            return PackageFiles {
                verdict: Verdict::Unchanged,
                changed: 0,
                missing: 0,
                unreadable: 0,
                walked: 0,
                first: vec![],
                conffiles: conffiles_count,
                conffiles_first,
                conffiles_unread,
                conffiles_unreadable,
            }
        }
        Err(_) => return unknown(0, 0, 0, 0, vec![]),
    };
    let Ok(entries) = apt::parse_md5sums(&sums, v.max_files) else {
        return unknown(0, 0, 0, 0, vec![]);
    };
    let (mut changed, mut missing, mut unreadable, mut walked) = (0u32, 0u32, 0u32, 0u32);
    let mut first = Vec::new();
    for (rel, want) in entries {
        let abs = format!("/{rel}");
        if conffiles.contains(&abs) {
            continue;
        }
        let at = Path::new(&rel);
        match digest(v.root, at, v.use_openat2, budget, &mut walked) {
            Digest::Done(d) if d == want => {}
            Digest::Done(_) => {
                changed = changed.saturating_add(1);
                if first.len() < v.max_first {
                    first.push(abs);
                }
            }
            Digest::Missing => missing = missing.saturating_add(1),
            Digest::Unreadable => unreadable = unreadable.saturating_add(1),
            Digest::OverBudget => return unknown(changed, missing, unreadable, walked, first),
        }
    }
    PackageFiles {
        verdict: if changed > 0 {
            Verdict::Changed
        } else {
            Verdict::Unchanged
        },
        changed,
        missing,
        unreadable,
        walked,
        first,
        conffiles: conffiles_count,
        conffiles_first,
        conffiles_unread,
        conffiles_unreadable,
    }
}

/// The top-level names that merged-`/usr` systems make links to
/// `usr/<same name>`. Only these links are followed, and only to there.
pub const MERGED_USR: &[&str] = &["lib", "lib32", "lib64", "libx32", "bin", "sbin"];

/// Whether `name` (one of [`MERGED_USR`]) is, directly under the root
/// directory `root`, a link that reads exactly `usr/<name>`. The link is
/// read, never followed. The discovery scanner uses the same test to fold
/// `/bin` and the like into `/usr`.
pub fn is_merged_usr_link<Fd: std::os::fd::AsFd>(root: Fd, name: &str) -> bool {
    if !MERGED_USR.contains(&name) {
        return false;
    }
    let want = format!("usr/{name}");
    rustix::fs::readlinkat(root, name, Vec::new()).is_ok_and(|t| t.as_bytes() == want.as_bytes())
}

/// Flags for the file finally opened.
fn file_flags() -> rustix::fs::OFlags {
    use rustix::fs::OFlags;
    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY
}

fn open_err(e: rustix::io::Errno) -> ReadErr {
    use rustix::io::Errno;
    match e {
        Errno::NOENT | Errno::NOTDIR => ReadErr::Missing,
        Errno::LOOP => ReadErr::Untrusted,
        _ => ReadErr::Unreadable,
    }
}

/// The components of `rel` under the root, with a leading merged-`/usr`
/// link replaced by `usr/<name>` when `root` holds exactly that link.
/// `None` for a path that climbs (`..`).
fn installed_components(root: &rustix::fd::OwnedFd, rel: &Path) -> Option<Vec<std::ffi::OsString>> {
    use std::path::Component;
    let mut parts = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(n) => parts.push(n.to_os_string()),
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    if parts.len() > 1 {
        let first = parts[0].to_str().filter(|n| MERGED_USR.contains(n));
        if let Some(first) = first.map(str::to_string) {
            if is_merged_usr_link(root, &first) {
                parts[0] = "usr".into();
                parts.insert(1, first.into());
            }
        }
    }
    Some(parts)
}

/// Open the installed file `rel` under `root` as described in the crate
/// documentation. `openat2` is tried first when `use_openat2` is set. The
/// flag is true when the file was opened by the component walk.
pub fn open_installed(
    root: &Path,
    rel: &Path,
    use_openat2: bool,
) -> Result<(std::fs::File, bool), ReadErr> {
    use pezate_safe_open::Route;
    use rustix::fs::{Mode, OFlags, ResolveFlags};
    use rustix::io::Errno;
    const BELOW: ResolveFlags = ResolveFlags::NO_SYMLINKS
        .union(ResolveFlags::NO_MAGICLINKS)
        .union(ResolveFlags::BENEATH);
    let root = rustix::fs::open(
        root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ReadErr::Unreadable)?;
    let Some(parts) = installed_components(&root, rel) else {
        return Err(ReadErr::Unreadable);
    };
    if parts.is_empty() {
        return Err(ReadErr::Unreadable);
    }
    let joined: PathBuf = parts.iter().collect();
    let walk = || {
        pezate_safe_open::walk(&root, &joined, file_flags(), Mode::empty(), BELOW)
            .map(|fd| (std::fs::File::from(fd), true))
            .map_err(open_err)
    };
    if !use_openat2 {
        return walk();
    }
    // ENOSYS (no openat2 in this kernel, or a seccomp filter such as
    // systemd's RestrictSUIDSGID=yes) is walked by pezate_safe_open itself.
    match pezate_safe_open::openat2_route(&root, &joined, file_flags(), Mode::empty(), BELOW) {
        Ok((fd, route)) => Ok((std::fs::File::from(fd), route == Route::Walk)),
        // A sandbox that refuses it with EPERM: the walk is as strict.
        Err(Errno::PERM) => walk(),
        Err(e) => Err(open_err(e)),
    }
}

enum Digest {
    Done([u8; 16]),
    Missing,
    Unreadable,
    OverBudget,
}

/// MD5 of the regular file `rel` under `root`, opened by
/// [`open_installed`] and without blocking on a FIFO. `walked` counts the
/// files opened by the component walk.
fn digest(
    root: &Path,
    rel: &Path,
    use_openat2: bool,
    budget: &mut u64,
    walked: &mut u32,
) -> Digest {
    use rustix::fs::FileType;
    let mut f = match open_installed(root, rel, use_openat2) {
        Ok((f, by_walk)) => {
            if by_walk {
                *walked = walked.saturating_add(1);
            }
            f
        }
        Err(ReadErr::Missing) => return Digest::Missing,
        Err(_) => return Digest::Unreadable,
    };
    let Ok(st) = rustix::fs::fstat(&f) else {
        return Digest::Unreadable;
    };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Digest::Unreadable;
    }
    let size = u64::try_from(st.st_size).unwrap_or(u64::MAX);
    if size > *budget {
        *budget = 0;
        return Digest::OverBudget;
    }
    let mut h = pezate_pkgdb::md5::Md5::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Digest::Unreadable,
        };
        let n64 = n as u64;
        if n64 > *budget {
            *budget = 0;
            return Digest::OverBudget;
        }
        *budget -= n64;
        h.update(&buf[..n]);
    }
    Digest::Done(h.finish())
}

#[cfg(test)]
mod tests;

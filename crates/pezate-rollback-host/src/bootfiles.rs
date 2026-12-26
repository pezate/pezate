// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the boot configuration's files for [`crate::bootcfg`],
//! below a root directory (`/` in production, a test tree in tests).
//!
//! Every path is relative to the root and opened with
//! [`pezate_safe_open::openat2`] and `RESOLVE_NO_SYMLINKS |
//! RESOLVE_BENEATH`: no link is followed in any component. A file must be
//! a regular file of the given owner, not writable by group or others
//! (mode 0600 or 0400 is fine: Ubuntu's `grub.cfg` is 0600), and at most
//! the given size. It is opened with `O_NONBLOCK`, so a FIFO put in its
//! place never blocks the open. Missing (`ENOENT`, or `ENOTDIR` on the
//! way) is `Ok(None)`; everything else is an error detail.

use std::io::Read;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{self as rfs, FileType, Mode, OFlags, ResolveFlags};
use rustix::io::Errno;

const RESOLVE: ResolveFlags = ResolveFlags::NO_SYMLINKS.union(ResolveFlags::BENEATH);

/// Why a file could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadError {
    /// A link somewhere on the path.
    Link,
    /// Not a regular file (or, for [`list_dir`], not a directory).
    NotFile,
    /// Another owner.
    WrongOwner,
    /// Writable by group or others.
    Writable,
    /// Larger than allowed.
    TooLarge,
    /// Not of the size asked for ([`read_file_sized`]).
    SizeDiffers,
    /// Any other failure.
    Unreadable,
}

/// Open the root directory (`O_PATH`).
pub fn open_root(root: &Path) -> Result<OwnedFd, ReadError> {
    rfs::open(
        root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| ReadError::Unreadable)
}

fn open_under<Fd: AsFd>(root: Fd, rel: &str, flags: OFlags) -> Result<Option<OwnedFd>, ReadError> {
    // `openat2` refuses `O_NONBLOCK` and `O_NOCTTY` with `O_PATH`.
    let extra = if flags.contains(OFlags::PATH) {
        OFlags::empty()
    } else {
        OFlags::NONBLOCK | OFlags::NOCTTY
    };
    let root = root.as_fd();
    match pezate_safe_open::openat2(
        root,
        rel,
        flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | extra,
        Mode::empty(),
        RESOLVE,
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        // `O_DIRECTORY` on a link, or on a file, answers `ENOTDIR` too: only
        // a path that is not there at all is missing.
        Err(Errno::NOTDIR) => match rfs::statat(root, rel, rfs::AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
            Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Symlink => {
                Err(ReadError::Link)
            }
            Ok(_) => Err(ReadError::NotFile),
            Err(_) => Err(ReadError::Unreadable),
        },
        Err(Errno::LOOP) => Err(ReadError::Link),
        Err(_) => Err(ReadError::Unreadable),
    }
}

/// Where a file read by [`read_file_on`] lives, from its own descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    /// `st_dev` (a btrfs subvolume has a device number of its own).
    pub dev: u64,
    /// `f_type` from `fstatfs` (`MSDOS_SUPER_MAGIC` for vfat).
    pub fs_type: u64,
}

/// `fstatfs`'s `f_type` for vfat.
pub const MSDOS_SUPER_MAGIC: u64 = 0x4d44;

/// The [`Place`] of an open descriptor.
pub fn place<Fd: AsFd>(fd: Fd) -> Result<Place, ReadError> {
    let fd = fd.as_fd();
    let st = rfs::fstat(fd).map_err(|_| ReadError::Unreadable)?;
    let fs = rfs::fstatfs(fd).map_err(|_| ReadError::Unreadable)?;
    #[allow(clippy::unnecessary_fallible_conversions, clippy::useless_conversion)]
    let fs_type = u64::try_from(fs.f_type).map_err(|_| ReadError::Unreadable)?;
    Ok(Place {
        dev: st.st_dev,
        fs_type,
    })
}

/// The `st_dev` of the regular file at `rel` below `root`, from a
/// descriptor opened with `O_PATH | O_NOFOLLOW` (no read access is
/// needed, and no link is followed in any component); `Ok(None)` when it
/// is missing. A link is [`ReadError::Link`], any other kind
/// [`ReadError::NotFile`].
pub fn file_dev<Fd: AsFd>(root: Fd, rel: &str) -> Result<Option<u64>, ReadError> {
    let Some(fd) = open_under(root, rel, OFlags::PATH)? else {
        return Ok(None);
    };
    let st = rfs::fstat(&fd).map_err(|_| ReadError::Unreadable)?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => Ok(Some(st.st_dev)),
        FileType::Symlink => Err(ReadError::Link),
        _ => Err(ReadError::NotFile),
    }
}

/// The `st_dev` of the directory at `rel` below `root` (`.` for the root
/// itself), opened with `O_PATH | O_DIRECTORY | O_NOFOLLOW` and no link in
/// any component; `Ok(None)` when it is missing.
pub fn dir_dev<Fd: AsFd>(root: Fd, rel: &str) -> Result<Option<u64>, ReadError> {
    let Some(fd) = open_under(root, rel, OFlags::PATH | OFlags::DIRECTORY)? else {
        return Ok(None);
    };
    let st = rfs::fstat(&fd).map_err(|_| ReadError::Unreadable)?;
    Ok(Some(st.st_dev))
}

/// The directory at `rel` below `root`, opened `O_RDONLY | O_DIRECTORY`
/// with no link in any component (for reading its entries); `Ok(None)`
/// when it is missing.
pub fn open_dir<Fd: AsFd>(root: Fd, rel: &str) -> Result<Option<OwnedFd>, ReadError> {
    open_under(root, rel, OFlags::RDONLY | OFlags::DIRECTORY)
}

/// Read `rel` below `root`: at most `max` bytes, owned by `owner`.
pub fn read_file<Fd: AsFd>(
    root: Fd,
    rel: &str,
    owner: u32,
    max: usize,
) -> Result<Option<Vec<u8>>, ReadError> {
    Ok(read_file_on(root, rel, owner, max)?.map(|(b, _)| b))
}

/// [`read_file`], with the [`Place`] of the descriptor the bytes were read
/// from (so the file system is checked on what was read, not on a mount
/// table read before or after).
pub fn read_file_on<Fd: AsFd>(
    root: Fd,
    rel: &str,
    owner: u32,
    max: usize,
) -> Result<Option<(Vec<u8>, Place)>, ReadError> {
    read_checked(root, rel, owner, max, None)
}

/// [`read_file_on`] of a file that must be exactly `size` bytes: the
/// `st_size` of the descriptor it is read from is compared first (after
/// the bound `max`, so a file over it is still [`ReadError::TooLarge`]),
/// and a file of another size is [`ReadError::SizeDiffers`] without being
/// read. The bytes read are compared again (the file may change between
/// `fstat` and the read).
pub fn read_file_sized<Fd: AsFd>(
    root: Fd,
    rel: &str,
    owner: u32,
    max: usize,
    size: usize,
) -> Result<Option<(Vec<u8>, Place)>, ReadError> {
    read_checked(root, rel, owner, max, Some(size))
}

fn read_checked<Fd: AsFd>(
    root: Fd,
    rel: &str,
    owner: u32,
    max: usize,
    size: Option<usize>,
) -> Result<Option<(Vec<u8>, Place)>, ReadError> {
    let Some(fd) = open_under(root, rel, OFlags::RDONLY)? else {
        return Ok(None);
    };
    let at = place(&fd)?;
    let st = rfs::fstat(&fd).map_err(|_| ReadError::Unreadable)?;
    match FileType::from_raw_mode(st.st_mode) {
        FileType::RegularFile => {}
        FileType::Symlink => return Err(ReadError::Link),
        _ => return Err(ReadError::NotFile),
    }
    if st.st_uid != owner {
        return Err(ReadError::WrongOwner);
    }
    if st.st_mode & 0o022 != 0 {
        return Err(ReadError::Writable);
    }
    // The size the descriptor reports, before anything is read: over
    // `max`, or not the size asked for, ends here.
    let st_size = u64::try_from(st.st_size).map_err(|_| ReadError::Unreadable)?;
    if st_size > max as u64 {
        return Err(ReadError::TooLarge);
    }
    if size.is_some_and(|n| st_size != n as u64) {
        return Err(ReadError::SizeDiffers);
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ReadError::Unreadable)?;
    if buf.len() > max {
        return Err(ReadError::TooLarge);
    }
    if size.is_some_and(|n| buf.len() != n) {
        return Err(ReadError::SizeDiffers);
    }
    Ok(Some((buf, at)))
}

/// The entry names of the directory `rel` below `root` (without `.` and
/// `..`), sorted; `Ok(None)` when it does not exist. A name that is not
/// UTF-8 is [`ReadError::Unreadable`].
pub fn list_dir<Fd: AsFd>(root: Fd, rel: &str) -> Result<Option<Vec<String>>, ReadError> {
    let Some(fd) = open_under(root, rel, OFlags::RDONLY | OFlags::DIRECTORY)? else {
        return Ok(None);
    };
    let dir = rfs::Dir::read_from(&fd).map_err(|_| ReadError::Unreadable)?;
    let mut names = Vec::new();
    for entry in dir {
        let entry = entry.map_err(|_| ReadError::Unreadable)?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| ReadError::Unreadable)?;
        if name != "." && name != ".." {
            names.push(name.to_string());
        }
    }
    names.sort();
    Ok(Some(names))
}

/// The paths below the root whose presence marks a host that has dracut:
/// the configuration file named in dracut.conf(5), and the program
/// itself, dracut(8), in its merged-`/usr` spelling (so that no `/bin`
/// or `/sbin` link is on the way) and in `/usr/local`, where a copy
/// installed outside dpkg goes.
pub const DRACUT_TRACES: &[&str] = &[
    "etc/dracut.conf",
    "usr/bin/dracut",
    "usr/sbin/dracut",
    "usr/local/bin/dracut",
    "usr/local/sbin/dracut",
];
/// The administrator's configuration directory named in dracut.conf(5):
/// a host with anything in it has dracut. An empty one does not count.
/// The packages' directory, `usr/lib/dracut/dracut.conf.d`, is not
/// looked at: packages that do not build an initramfs put files there
/// too (on Ubuntu 24.04, snapd's `50-snapd.conf`), and nothing reads them
/// without the program.
/// Measured on Ubuntu 24.04 only: measure again when a release is added
/// to the boot gates' distribution table.
pub const DRACUT_CONF_DIRS: &[&str] = &["etc/dracut.conf.d"];
/// dpkg's directory of per-package files (`<name>[:<arch>].list`).
pub const DPKG_INFO: &str = "var/lib/dpkg/info";

/// Whether `name`, an entry of [`DPKG_INFO`], is the file list of the
/// package `dracut` or of a `dracut-*` package (any architecture), but
/// `dracut-install`: that package holds only the helper program
/// `dracut-install` and ships on hosts that build their initramfs with
/// initramfs-tools.
/// Measured on Ubuntu 24.04 only: measure again when a release is added
/// to the boot gates' distribution table.
pub fn is_dracut_list(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".list") else {
        return false;
    };
    let pkg = stem.split_once(':').map_or(stem, |(p, _)| p);
    pkg == "dracut" || (pkg.starts_with("dracut-") && pkg != "dracut-install")
}

/// Whether the host below `root` has dracut: one of [`DRACUT_TRACES`]
/// exists (of any type), one of [`DRACUT_CONF_DIRS`] has an entry (one
/// that is not a directory, or cannot be read, is `Err`), or dpkg has the file list of a dracut package
/// ([`is_dracut_list`]; a package removed but not purged counts too, on
/// the closing side). A [`DPKG_INFO`] that is missing gives no package.
/// Any other error is `Err` (the caller refuses).
pub fn dracut_host<Fd: AsFd>(root: Fd) -> Result<bool, ReadError> {
    for trace in DRACUT_TRACES {
        if exists(root.as_fd(), trace)? {
            return Ok(true);
        }
    }
    for dir in DRACUT_CONF_DIRS {
        if list_dir(root.as_fd(), dir)?.is_some_and(|n| !n.is_empty()) {
            return Ok(true);
        }
    }
    Ok(list_dir(root.as_fd(), DPKG_INFO)?
        .unwrap_or_default()
        .iter()
        .any(|n| is_dracut_list(n)))
}

/// Whether anything (of any type, a link included) is at `rel` below
/// `root`; an error other than "missing" is [`ReadError::Unreadable`].
pub fn exists<Fd: AsFd>(root: Fd, rel: &str) -> Result<bool, ReadError> {
    let (parent, name) = match rel.rsplit_once('/') {
        Some((p, n)) => (Some(p), n),
        None => (None, rel),
    };
    let dir = match parent {
        Some(p) => match open_under(root, p, OFlags::PATH | OFlags::DIRECTORY)? {
            Some(d) => d,
            None => return Ok(false),
        },
        None => {
            open_under(root, ".", OFlags::PATH | OFlags::DIRECTORY)?.ok_or(ReadError::Unreadable)?
        }
    };
    match rfs::statat(&dir, name, rfs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(_) => Err(ReadError::Unreadable),
    }
}

/// The bytes of `os-release` below `root`: `/etc/os-release`, or
/// `/usr/lib/os-release` when the first is a link (as on Ubuntu) or
/// missing ([`pezate_safe_open::os_release::read_os_release`]).
pub fn read_os_release(root: &Path, owner: u32) -> Result<Vec<u8>, &'static str> {
    pezate_safe_open::os_release::read_os_release(
        root,
        owner,
        crate::bootcfg::MAX_OS_RELEASE as u64,
    )
    .map(|f| f.bytes)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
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

    fn tree(tag: &str) -> TmpDir {
        let root =
            std::env::temp_dir().join(format!("pezate-bootfiles-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("boot/grub")).unwrap();
        TmpDir(root)
    }

    fn uid() -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    #[test]
    fn dracut_lists_and_traces() {
        for n in [
            "dracut.list",
            "dracut:amd64.list",
            "dracut-core.list",
            "dracut-core:arm64.list",
            "dracut-network.list",
        ] {
            assert!(is_dracut_list(n), "{n}");
        }
        for n in [
            "dracut.md5sums",
            "dracut-core.triggers",
            "dracutx.list",
            "initramfs-tools.list",
            "libdracut.list",
            "dracut-install.list",
            "dracut-install:amd64.list",
            "dracut",
        ] {
            assert!(!is_dracut_list(n), "{n}");
        }
        let root = tree("dracut");
        let fd = open_root(&root).unwrap();
        // No dpkg directory at all, then one without dracut.
        assert_eq!(dracut_host(&fd), Ok(false));
        std::fs::create_dir_all(root.join(DPKG_INFO)).unwrap();
        std::fs::write(root.join(DPKG_INFO).join("initramfs-tools.list"), b"").unwrap();
        assert_eq!(dracut_host(&fd), Ok(false));
        std::fs::write(root.join(DPKG_INFO).join("dracut-core.list"), b"").unwrap();
        assert_eq!(dracut_host(&fd), Ok(true));
        std::fs::remove_file(root.join(DPKG_INFO).join("dracut-core.list")).unwrap();
        for trace in DRACUT_TRACES {
            std::fs::create_dir_all(root.join(trace)).unwrap();
            assert_eq!(dracut_host(&fd), Ok(true), "{trace}");
            std::fs::remove_dir(root.join(trace)).unwrap();
        }
        assert_eq!(dracut_host(&fd), Ok(false));
        // A configuration directory counts once it has an entry.
        for dir in DRACUT_CONF_DIRS {
            std::fs::create_dir_all(root.join(dir)).unwrap();
            assert_eq!(dracut_host(&fd), Ok(false), "{dir}");
            std::fs::write(root.join(dir).join("10-x.conf"), b"").unwrap();
            assert_eq!(dracut_host(&fd), Ok(true), "{dir}");
            std::fs::remove_file(root.join(dir).join("10-x.conf")).unwrap();
        }
        // One that is not a directory is not read as empty.
        std::fs::remove_dir(root.join("etc/dracut.conf.d")).unwrap();
        std::fs::write(root.join("etc/dracut.conf.d"), b"").unwrap();
        assert!(dracut_host(&fd).is_err());
        std::fs::remove_file(root.join("etc/dracut.conf.d")).unwrap();
        assert_eq!(dracut_host(&fd), Ok(false));
        // The program alone, as a plain file, in either directory.
        for prog in [
            "usr/bin/dracut",
            "usr/sbin/dracut",
            "usr/local/bin/dracut",
            "usr/local/sbin/dracut",
        ] {
            assert!(DRACUT_TRACES.contains(&prog), "{prog}");
            std::fs::write(root.join(prog), b"#!/bin/sh\n").unwrap();
            assert_eq!(dracut_host(&fd), Ok(true), "{prog}");
            std::fs::remove_file(root.join(prog)).unwrap();
        }
        assert_eq!(dracut_host(&fd), Ok(false));
        // What a stock Ubuntu 24.04 has: the dracut-install package, and
        // snapd's file in the packages' configuration directory.
        std::fs::create_dir_all(root.join("usr/lib/dracut/dracut.conf.d")).unwrap();
        std::fs::write(
            root.join("usr/lib/dracut/dracut.conf.d/50-snapd.conf"),
            b"x\n",
        )
        .unwrap();
        std::fs::write(root.join(DPKG_INFO).join("dracut-install.list"), b"").unwrap();
        assert_eq!(dracut_host(&fd), Ok(false));
        // Names that only start the same do not count.
        std::fs::write(root.join("usr/bin/dracut-old"), b"").unwrap();
        assert_eq!(dracut_host(&fd), Ok(false));
    }

    #[test]
    fn reads_only_plain_files_of_the_owner() {
        let root = tree("read");
        let f = root.join("boot/grub/grub.cfg");
        std::fs::write(&f, b"linux /vmlinuz\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let fd = open_root(&root).unwrap();
        let me = uid();
        assert_eq!(
            read_file(&fd, "boot/grub/grub.cfg", me, 100).unwrap(),
            Some(b"linux /vmlinuz\n".to_vec())
        );
        assert_eq!(
            read_file(&fd, "boot/grub/grub.cfg", me + 1, 100),
            Err(ReadError::WrongOwner)
        );
        assert_eq!(
            read_file(&fd, "boot/grub/grub.cfg", me, 3),
            Err(ReadError::TooLarge)
        );
        assert_eq!(read_file(&fd, "boot/grub/none", me, 100), Ok(None));
        assert_eq!(read_file(&fd, "nodir/x/y", me, 100), Ok(None));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(
            read_file(&fd, "boot/grub/grub.cfg", me, 100),
            Err(ReadError::Writable)
        );
        assert_eq!(
            read_file(&fd, "boot/grub", me, 100),
            Err(ReadError::NotFile)
        );
        // A link, at the end or on the way.
        std::os::unix::fs::symlink(&f, root.join("boot/link.cfg")).unwrap();
        std::os::unix::fs::symlink(root.join("boot/grub"), root.join("grub")).unwrap();
        assert_eq!(
            read_file(&fd, "boot/link.cfg", me, 100),
            Err(ReadError::Link)
        );
        assert_eq!(
            read_file(&fd, "grub/grub.cfg", me, 100),
            Err(ReadError::Link)
        );
        // A FIFO does not block.
        rfs::mknodat(
            rfs::CWD,
            root.join("boot/fifo"),
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        assert_eq!(
            read_file(&fd, "boot/fifo", me, 100),
            Err(ReadError::NotFile)
        );
        assert!(exists(&fd, "boot/link.cfg").unwrap());
        assert!(exists(&fd, "boot").unwrap());
        assert!(!exists(&fd, "boot/none").unwrap());
        assert!(!exists(&fd, "none/x").unwrap());
        assert_eq!(
            list_dir(&fd, "boot").unwrap(),
            Some(vec![
                "fifo".to_string(),
                "grub".to_string(),
                "link.cfg".to_string()
            ])
        );
        assert_eq!(list_dir(&fd, "none").unwrap(), None);
        assert_eq!(list_dir(&fd, "grub"), Err(ReadError::Link));
        assert_eq!(list_dir(&fd, "boot/link.cfg"), Err(ReadError::Link));
        assert_eq!(list_dir(&fd, "boot/grub/grub.cfg"), Err(ReadError::NotFile));
        // A file on the way is "missing", as there is nothing below it.
        assert_eq!(read_file(&fd, "boot/grub/grub.cfg/x", me, 100), Ok(None));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_sized_read_compares_the_size_first() {
        let root = tree("sized");
        let f = root.join("boot/grub/img.efi");
        std::fs::write(&f, b"0123456789").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let fd = open_root(&root).unwrap();
        let me = uid();
        let read = |max, size| read_file_sized(&fd, "boot/grub/img.efi", me, max, size);
        assert_eq!(
            read(100, 10).unwrap().map(|(b, _)| b),
            Some(b"0123456789".to_vec())
        );
        assert_eq!(read(100, 9), Err(ReadError::SizeDiffers));
        assert_eq!(read(100, 11), Err(ReadError::SizeDiffers));
        // Over the bound is TooLarge, whatever size was asked for.
        assert_eq!(read(9, 9), Err(ReadError::TooLarge));
        assert_eq!(read(9, 10), Err(ReadError::TooLarge));
        // The other checks still come first.
        assert_eq!(
            read_file_sized(&fd, "boot/grub/img.efi", me + 1, 100, 10),
            Err(ReadError::WrongOwner)
        );
        assert_eq!(
            read_file_sized(&fd, "boot/grub/none", me, 100, 10),
            Ok(None)
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}

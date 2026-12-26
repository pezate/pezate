// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The last net of the boot check. The rules of [`crate::classify`] and
//! [`crate::info`] see the files and triggers dpkg keeps for the version
//! installed now and the parts of the new `.deb`; a maintainer script
//! that builds the initramfs by itself, or a dracut hook, is not seen
//! there. Without a snapshot to compare with, two things close that:
//!
//! - [`dracut_present`]: a host that has dracut (a package of that name
//!   installed, or a trace of it, by the executor's rule) is never saved
//!   (`diff_kernel_boot`, detail `dracut`): its hook directories are not
//!   in the tables.
//! - [`esp_entries`]: a host whose EFI system partition or extended boot
//!   loader partition (looked for at [`ESP_DIRS`], `/boot` among them)
//!   holds a `loader/entries` directory (type #1 entries), an
//!   `EFI/Linux` entry (type #2 entries, unified kernel images) or a
//!   directory named like a machine id (32 hexadecimal digits) boots the
//!   systemd-boot or kernel-install way, with the kernel and initrd on
//!   the ESP, which the listing below does not enter; it is never saved
//!   (`diff_kernel_boot`, detail `esp_entries`), and never restored
//!   either (the restore looks again). Only names are read: the top of
//!   each directory, and `loader` and `EFI` one level down; nothing
//!   deeper is opened. Names are compared without case, as the ESP is
//!   usually FAT. The layout is the one the Boot Loader Specification
//!   (uapi-group.org) and kernel-install(8) describe.
//! - [`listing_sha256`]: the save records the SHA-256 of a listing of
//!   `/boot` in the record, and the restore lists `/boot` again and
//!   refuses when it differs (`diff_state_moved`, `boot_changed`): the
//!   previous packages would not put the boot files back.
//!
//! The listing reads metadata only, from descriptors, one name at a time
//! and never following a link (statx(2) through `statat` with
//! `AT_SYMLINK_NOFOLLOW` and `AT_NO_AUTOMOUNT`): for each entry its path
//! from `/boot`, its type, the low 12 bits of its mode, its owner and
//! group, its size, its modification and status change times (the
//! change time moves on every write, and no program can set it back),
//! and a link's target. A directory gets no size and no times: its
//! entries are listed by name, which is what its content is, and its
//! times move whenever a file in it is replaced. The boot loader's
//! environment block, a regular file or a link at exactly one of
//! [`GRUBENV_PATHS`], is left out: it is rewritten by an ordinary boot
//! (the "record fail" flag set at start and cleared once the boot
//! succeeded, grub-editenv(1)), so listing it would make one reboot
//! between the save and the restore close every restore. Anything else
//! of that name (deeper, elsewhere, a directory or a device) is listed
//! as any other. What a new package writes into the environment block
//! (a `saved_entry`, for example) is not seen by the listing. An entry on another device
//! than `/boot` (a mount such as the EFI system partition, or an
//! automount point) is listed by its name only and never entered, so
//! that an automount that comes and goes does not change the listing.

use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;

use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::dpkg_status::Status;

/// The deepest directory listed below `/boot`.
pub const MAX_DEPTH: usize = 8;
/// The most entries listed.
pub const MAX_ENTRIES: usize = 20_000;
/// The longest link target read.
pub const MAX_TARGET: usize = 4096;
/// Where the EFI system partition is mounted (below `/`), looked at by
/// [`esp_entries`].
/// `boot` is among them: the extended boot loader partition, or an ESP
/// mounted at `/boot`.
pub const ESP_DIRS: &[&str] = &["boot/efi", "efi", "boot"];

/// The boot loader's environment block, from `/boot`, left out of the
/// listing when a regular file or a link (see the module documentation).
pub const GRUBENV_PATHS: &[&[u8]] = &[b"/grub/grubenv", b"/grub2/grubenv"];

/// Whether dracut is on the host (see the module documentation), by
/// the same rule as the executor's gate
/// ([`pezate_rollback_host::bootfiles::dracut_host`]): a package named
/// `dracut` or `dracut-*` but `dracut-install` installed (from the dpkg
/// status here, from dpkg's file lists there), the program in
/// `/usr/bin`, `/usr/sbin`, `/usr/local/bin` or `/usr/local/sbin`,
/// `/etc/dracut.conf`, or an entry in `/etc/dracut.conf.d`. The
/// packages' directory `/usr/lib/dracut` (and its `dracut.conf.d`) is
/// never looked at: Ubuntu 24.04 ships `dracut-install` and snapd's
/// `50-snapd.conf` there on hosts that build their initramfs with
/// initramfs-tools. What cannot be looked at counts as there (closing
/// side).
pub fn dracut_present(root: &Path, status: &Status) -> bool {
    use pezate_rollback_host::bootfiles::{dracut_host, is_dracut_list};
    let named = status
        .iter()
        .any(|((n, _), p)| p.installed() && is_dracut_list(&format!("{n}.list")));
    if named {
        return true;
    }
    let Ok(rootfd) = rfs::open(
        root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return true;
    };
    dracut_host(&rootfd).unwrap_or(true)
}

fn open_no_link<Fd: AsFd>(dir: Fd, name: &str) -> Result<Option<OwnedFd>, &'static str> {
    match rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => Ok(Some(fd)),
        Err(Errno::NOENT) => Ok(None),
        // A link, or not a directory, where a directory is looked for:
        // closing side.
        Err(_) => Err("esp_unreadable"),
    }
}

/// Whether `name` looks like a machine id: 32 hexadecimal digits
/// (machine-id(5)); either case, as the ESP is usually FAT.
fn machine_id_like(name: &[u8]) -> bool {
    name.len() == 32 && name.iter().all(u8::is_ascii_hexdigit)
}

/// Whether an ESP below `root` (see the module documentation) holds a
/// `loader/entries` directory, an `EFI/Linux` entry or a directory named
/// like a machine id.
/// A missing ESP directory is not one; one that is a link or cannot be
/// read is `Err` with a fixed word (closing side).
pub fn esp_entries(root: &Path) -> Result<bool, &'static str> {
    let rootfd = rfs::open(
        root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "esp_unreadable")?;
    for rel in ESP_DIRS {
        let mut fd: Option<OwnedFd> = None;
        let mut gone = false;
        for part in rel.split('/') {
            let next = match &fd {
                None => open_no_link(&rootfd, part)?,
                Some(d) => open_no_link(d, part)?,
            };
            match next {
                Some(n) => fd = Some(n),
                None => {
                    gone = true;
                    break;
                }
            }
        }
        let Some(esp) = fd.filter(|_| !gone) else {
            continue;
        };
        let names = crate::store::names_of(&esp).map_err(|_| "esp_unreadable")?;
        for n in names {
            let st = rfs::statat(
                &esp,
                n.as_c_str(),
                AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT,
            )
            .map_err(|_| "esp_unreadable")?;
            let t = FileType::from_raw_mode(st.st_mode);
            let b = n.to_bytes();
            if machine_id_like(b) && t != FileType::RegularFile {
                return Ok(true);
            }
            if b.eq_ignore_ascii_case(b"loader") {
                if t != FileType::Directory {
                    return Ok(true);
                }
                let loader = rfs::openat(
                    &esp,
                    n.as_c_str(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| "esp_unreadable")?;
                let inner = crate::store::names_of(&loader).map_err(|_| "esp_unreadable")?;
                if inner
                    .iter()
                    .any(|e| e.to_bytes().eq_ignore_ascii_case(b"entries"))
                {
                    return Ok(true);
                }
            }
            if b.eq_ignore_ascii_case(b"efi") && t == FileType::Directory {
                let efi = rfs::openat(
                    &esp,
                    n.as_c_str(),
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| "esp_unreadable")?;
                let inner = crate::store::names_of(&efi).map_err(|_| "esp_unreadable")?;
                if inner
                    .iter()
                    .any(|e| e.to_bytes().eq_ignore_ascii_case(b"linux"))
                {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

struct Walk {
    hash: Sha256,
    entries: usize,
    dev: u64,
}

fn kind(t: FileType) -> &'static str {
    match t {
        FileType::RegularFile => "file",
        FileType::Directory => "dir",
        FileType::Symlink => "link",
        _ => "other",
    }
}

impl Walk {
    fn line(&mut self, path: &[u8], st: &rfs::Stat, target: Option<&[u8]>) {
        let t = FileType::from_raw_mode(st.st_mode);
        let dir = t == FileType::Directory;
        let (size, mtime, ctime) = if dir {
            (0, (0, 0), (0, 0))
        } else {
            (
                st.st_size,
                (st.st_mtime, st.st_mtime_nsec),
                (st.st_ctime, st.st_ctime_nsec),
            )
        };
        self.hash.update(path);
        self.hash.update(
            format!(
                "\0{} {:o} {} {} {} {}.{} {}.{}\0",
                kind(t),
                st.st_mode & 0o7777,
                st.st_uid,
                st.st_gid,
                size,
                mtime.0,
                mtime.1,
                ctime.0,
                ctime.1
            )
            .as_bytes(),
        );
        self.hash.update(target.unwrap_or(b""));
        self.hash.update(b"\n");
    }

    fn dir(&mut self, fd: &OwnedFd, prefix: &[u8], depth: usize) -> Result<(), &'static str> {
        let names = crate::store::names_of(fd).map_err(|_| "boot_unreadable")?;
        for n in names {
            self.entries += 1;
            if self.entries > MAX_ENTRIES {
                return Err("boot_too_large");
            }
            let mut path = prefix.to_vec();
            path.push(b'/');
            path.extend_from_slice(n.to_bytes());
            let st = rfs::statat(
                fd,
                n.as_c_str(),
                AtFlags::SYMLINK_NOFOLLOW | AtFlags::NO_AUTOMOUNT,
            )
            .map_err(|_| "boot_unreadable")?;
            #[allow(clippy::useless_conversion, clippy::unnecessary_fallible_conversions)]
            let dev = u64::try_from(st.st_dev).unwrap_or(u64::MAX);
            if dev != self.dev {
                self.hash.update(&path);
                self.hash.update(b"\0mount\n");
                continue;
            }
            let t = FileType::from_raw_mode(st.st_mode);
            if GRUBENV_PATHS.contains(&path.as_slice())
                && matches!(t, FileType::RegularFile | FileType::Symlink)
            {
                continue;
            }
            match t {
                FileType::Symlink => {
                    let t = rfs::readlinkat(fd, n.as_c_str(), Vec::new())
                        .map_err(|_| "boot_unreadable")?;
                    if t.as_bytes().len() > MAX_TARGET {
                        return Err("boot_unreadable");
                    }
                    self.line(&path, &st, Some(t.as_bytes()));
                }
                FileType::Directory => {
                    self.line(&path, &st, None);
                    if depth + 1 >= MAX_DEPTH {
                        return Err("boot_too_deep");
                    }
                    let sub = rfs::openat(
                        fd,
                        n.as_c_str(),
                        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .map_err(|_| "boot_unreadable")?;
                    let again = rfs::fstat(&sub).map_err(|_| "boot_unreadable")?;
                    if again.st_ino != st.st_ino || again.st_dev != st.st_dev {
                        return Err("boot_unreadable");
                    }
                    self.dir(&sub, &path, depth + 1)?;
                }
                _ => self.line(&path, &st, None),
            }
        }
        Ok(())
    }
}

/// The SHA-256 (hex) of the listing of `boot` below `root` (see the
/// module documentation). A missing `/boot` lists as one fixed line; one
/// that is a link, or that cannot be read whole within the limits, is
/// `Err` with a fixed word.
pub fn listing_sha256(root: &Path) -> Result<String, &'static str> {
    let rootfd = rfs::open(
        root,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "boot_unreadable")?;
    let fd = match rfs::openat(
        &rootfd,
        "boot",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(crate::hex(&Sha256::digest(b"missing\n"))),
        Err(Errno::LOOP | Errno::NOTDIR) => return Err("boot_not_directory"),
        Err(_) => return Err("boot_unreadable"),
    };
    let st = rfs::fstat(fd.as_fd()).map_err(|_| "boot_unreadable")?;
    #[allow(clippy::useless_conversion, clippy::unnecessary_fallible_conversions)]
    let dev = u64::try_from(st.st_dev).unwrap_or(u64::MAX);
    let mut w = Walk {
        hash: Sha256::new(),
        entries: 0,
        dev,
    };
    w.line(b"", &st, None);
    w.dir(&fd, b"", 0)?;
    Ok(crate::hex(&w.hash.finalize()))
}

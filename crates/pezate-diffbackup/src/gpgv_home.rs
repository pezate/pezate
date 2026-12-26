// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Written from passwd(5), group(5), gpgv(1), fork(2), setgroups(2),
//! setgid(2), setuid(2), capabilities(7) and proc(5) only.
//!
//! Where and as whom `gpgv` runs for this helper.
//!
//! `gpgv` reads bytes that came from the network before their signature
//! is known to be good, so it never runs as root here: the child runs as
//! the dedicated unprivileged system user [`GPGV_USER`], looked up by
//! name in `/etc/passwd` at every call (no NSS), with that user's gid,
//! no supplementary group and an empty environment
//! (`pezate_apt_index::gpgv::DroppedRunner`). A missing user, uid or gid
//! 0, the executor's uid, a gid that `/etc/group` does not give the group
//! of the same name, or a gid that is the executor's or the overflow
//! group's refuses the call (`gpgv_failed`).
//!
//! Its home directories are made below
//! `/run/pezate-diffbackup/<plan_id>/gpgv` ([`GpgvBase`]):
//! `/run/pezate-diffbackup` is made by systemd-tmpfiles (owner root,
//! group [`GPGV_USER`]'s primary group, mode [`BASE_MODE`]; no unit's
//! `RuntimeDirectory=`, which would remove it when one unit stops) and
//! only checked here; this helper makes `<plan_id>` from its own checked
//! plan id (never a name from the unit) and `gpgv` in it, gives both, on
//! their descriptors, the owner root, the group of [`GPGV_USER`] (the
//! primary gid of its `/etc/passwd` entry, the same lookup as
//! [`account`]) and the mode [`BASE_MODE`], checks each of the three
//! (root's, of that group, that exact mode, a directory reached with no
//! link), and removes the whole `<plan_id>` tree when the call is over
//! ([`GpgvBase::finish`], [`remove_owned`]: the homes are the child
//! user's, so each directory is given back to root before its entries
//! are removed). A tree that cannot be removed is reported
//! ([`CLEANUP_FAILED`]), never ignored; a stale `<plan_id>` found at the
//! next call is removed the same way first.
//! The restore by hand goes through the same code.
//!
//! # The drop
//!
//! The child goes from root to [`GPGV_USER`] before `exec`: the standard
//! library's `CommandExt::gid` and `uid` call setgid(2), setgroups(2)
//! with an empty list, then setuid(2) in the child. Those need
//! `CAP_SETGID` and `CAP_SETUID` in this helper's effective set; without
//! `CAP_SETUID`, setuid(2) says `EPERM`, the child exits before `exec`
//! and nothing tells why. That is what every save from the shipped unit
//! met: with `User=root` the unit's process had an effective set without
//! `CAP_SETUID` (measured on a test VM with systemd 255: `CapEff` 0x4d
//! with `User=root`, 0xcd without; the bounding set 0xcd in both), while
//! the same helper run by hand, or from a unit without `User=`, had it.
//! So before each `gpgv` call [`check_drop_permitted`] reads the calling
//! thread's `CapEff` (proc(5), capabilities(7)) and refuses the call
//! when either capability is missing ([`DROP_NOT_PERMITTED`]); a child
//! that fails the drop anyway is `drop_failed`, one that runs with other
//! ids, groups or capabilities than asked for is `child_not_dropped`
//! (`pezate_apt_index::gpgv`), never plain `spawn`.
//!
//! The thread that forks the child also empties its own supplementary
//! groups first ([`drop_supplementary_groups`]; fork(2) copies the
//! calling thread's credentials), so that the child starts with none
//! whatever this helper was given: the order is setgroups(2) here, then
//! in the child setgid(2), setgroups(2), setuid(2). The child check in
//! `pezate_apt_index::gpgv` still refuses a child with any
//! supplementary group, or with uid or gid 0.
//!
//! [`BASE_MODE`] is `0710`, not `0700`: the child reaches its home by
//! path as [`GPGV_USER`], which needs search permission on every
//! directory above it, and gets it through the group only; others get
//! nothing, and nobody but root may list or write them. Each call's home
//! is then the child user's, mode `0700`.

use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

use rustix::fs::{self as rfs, Mode, OFlags};
use rustix::io::Errno;

use pezate_apt_index::fsread;
use pezate_apt_index::gpgv::DroppedRunner;

/// The user `gpgv` runs as.
pub const GPGV_USER: &str = "pezate-gpgv";
/// The directory tmpfiles makes.
pub const RUN_DIR: &str = "/run/pezate-diffbackup";
/// The mode of [`RUN_DIR`], `<plan_id>` and `gpgv`, whose group is
/// [`GPGV_USER`]'s (see the module documentation).
pub const BASE_MODE: u32 = 0o710;
/// The name of the base below `<plan_id>`.
pub const GPGV_DIR: &str = "gpgv";

/// The gid of the overflow group (`nogroup`), shared by unrelated
/// processes: never [`GPGV_USER`]'s.
pub const OVERFLOW_GID: u32 = 65_534;

/// The uid and gid of [`GPGV_USER`] in `passwd` (see the module
/// documentation). The gid must also be the one `group` gives the group
/// of that name, and must be neither the executor's (its primary gid in
/// `passwd`, or its group in `group`) nor [`OVERFLOW_GID`]: the base
/// directories give that group search permission.
pub fn account(passwd: &Path, group: &Path) -> Result<DroppedRunner, &'static str> {
    let p = pezate_rollback_host::accounts::read_accounts(passwd)
        .map_err(|_| "gpgv_user_unreadable")?;
    let g =
        pezate_rollback_host::accounts::read_accounts(group).map_err(|_| "gpgv_user_unreadable")?;
    let (uid, gid) =
        pezate_rollback_core::accounts::user(&p, GPGV_USER).ok_or("gpgv_user_missing")?;
    let exec = pezate_rollback_core::accounts::user(&p, crate::EXEC_USER);
    if uid == 0 || gid == 0 || exec.map(|(u, _)| u) == Some(uid) {
        return Err("gpgv_user_invalid");
    }
    if pezate_rollback_core::accounts::group(&g, GPGV_USER) != Some(gid) {
        return Err("gpgv_group_mismatch");
    }
    let exec_gid = pezate_rollback_core::accounts::group(&g, crate::EXEC_USER);
    if gid == OVERFLOW_GID || exec.map(|(_, eg)| eg) == Some(gid) || exec_gid == Some(gid) {
        return Err("gpgv_group_invalid");
    }
    Ok(DroppedRunner { uid, gid })
}

/// The word of a helper that may not drop to [`GPGV_USER`].
pub const DROP_NOT_PERMITTED: &str = "gpgv_drop_not_permitted";
/// `CAP_SETGID` (capabilities(7), linux/capability.h number 6).
pub const CAP_SETGID: u32 = 6;
/// `CAP_SETUID` (capabilities(7), number 7).
pub const CAP_SETUID: u32 = 7;

/// The one `CapEff:` line of a `/proc/<pid>/status` text (proc(5): a
/// hexadecimal mask); `None` when missing, repeated or not hexadecimal.
pub fn status_cap_eff(text: &str) -> Option<u64> {
    let mut found = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            let v = rest.trim();
            if found.is_some() || v.is_empty() || v.len() > 16 {
                return None;
            }
            found = Some(u64::from_str_radix(v, 16).ok()?);
        }
    }
    found
}

/// Whether a `/proc/<pid>/status` text shows `CAP_SETGID` and
/// `CAP_SETUID` in the effective set; else [`DROP_NOT_PERMITTED`].
pub fn drop_permitted(status: &str) -> Result<(), &'static str> {
    let need = (1u64 << CAP_SETGID) | (1u64 << CAP_SETUID);
    match status_cap_eff(status) {
        Some(eff) if eff & need == need => Ok(()),
        _ => Err(DROP_NOT_PERMITTED),
    }
}

/// [`drop_permitted`] for the calling thread (see the module
/// documentation, "The drop"); a status that cannot be read is
/// [`DROP_NOT_PERMITTED`] too.
pub fn check_drop_permitted() -> Result<(), &'static str> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open("/proc/thread-self/status")
        .and_then(|f| f.take(MAX_THREAD_STATUS).read_to_string(&mut text))
        .map_err(|_| DROP_NOT_PERMITTED)?;
    drop_permitted(&text)
}

/// The word of a supplementary group list that could not be emptied.
pub const GROUPS_NOT_DROPPED: &str = "gpgv_groups_not_dropped";

/// The most bytes read of `/proc/thread-self/status`.
const MAX_THREAD_STATUS: u64 = 64 * 1024;

/// The supplementary groups of a `/proc/<pid>/status` text (proc(5),
/// the one `Groups:` line, decimal ids separated by blanks); `None` when
/// the line is missing, repeated or not all numbers.
pub fn status_groups(text: &str) -> Option<Vec<u32>> {
    let mut found = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Groups:") {
            if found.is_some() {
                return None;
            }
            let ids: Option<Vec<u32>> = rest.split_whitespace().map(|w| w.parse().ok()).collect();
            found = Some(ids?);
        }
    }
    found
}

fn thread_groups() -> Option<Vec<u32>> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open("/proc/thread-self/status")
        .and_then(|f| f.take(MAX_THREAD_STATUS).read_to_string(&mut text))
        .ok()?;
    status_groups(&text)
}

/// Empty the calling thread's supplementary groups, so that the `gpgv`
/// child forked from it starts with none (see the module documentation,
/// "The drop"). A list that is already empty is left as it
/// is; one that cannot be read, or is not empty after setgroups(2), is
/// [`GROUPS_NOT_DROPPED`].
pub fn drop_supplementary_groups() -> Result<(), &'static str> {
    match thread_groups() {
        Some(g) if g.is_empty() => return Ok(()),
        Some(_) => {}
        None => return Err(GROUPS_NOT_DROPPED),
    }
    rustix::thread::set_thread_groups(&[]).map_err(|_| GROUPS_NOT_DROPPED)?;
    match thread_groups() {
        Some(g) if g.is_empty() => Ok(()),
        _ => Err(GROUPS_NOT_DROPPED),
    }
}

/// `/run/pezate-diffbackup/<plan_id>/gpgv`, made for one call and removed
/// with `<plan_id>` when dropped.
#[derive(Debug)]
pub struct GpgvBase {
    run: OwnedFd,
    plan_id: String,
    owner: u32,
    group: u32,
    /// The base's path, for `gpgv`'s `--homedir` below it.
    pub path: PathBuf,
}

fn make_checked(
    dir: &OwnedFd,
    name: &str,
    owner: u32,
    group: u32,
) -> Result<OwnedFd, &'static str> {
    match rfs::mkdirat(dir, name, Mode::RWXU) {
        Ok(()) => {}
        Err(_) => return Err("gpgv_base_create"),
    }
    let fd = rfs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| "gpgv_base_create")?;
    // The owner and group first: a change of owner may clear mode bits.
    std::os::unix::fs::fchown(&fd, Some(owner), Some(group)).map_err(|_| "gpgv_base_create")?;
    rfs::fchmod(&fd, Mode::from_raw_mode(BASE_MODE)).map_err(|_| "gpgv_base_create")?;
    drop(fd);
    fsread::open_dir_in_of(dir, name.as_bytes(), owner, Some(group), Some(BASE_MODE))
        .map_err(|_| "gpgv_base_unsafe")
}

impl GpgvBase {
    /// Make the base for `plan_id` below `run_dir` (a directory of
    /// `owner` and `group` with mode [`BASE_MODE`], checked, not made).
    /// `<plan_id>` and `gpgv` get the same owner, group and mode. A
    /// `<plan_id>` left by a run that stopped is removed first.
    pub fn make(
        run_dir: &Path,
        owner: u32,
        group: u32,
        plan_id: &str,
    ) -> Result<GpgvBase, &'static str> {
        if plan_id.contains(['/', '\\']) || !pezate_plan_model::is_plan_id(plan_id) {
            return Err("gpgv_base_plan_id");
        }
        let run = fsread::open_dir_of(run_dir, owner, Some(group), Some(BASE_MODE)).map_err(
            |p| match p {
                fsread::Problem::Missing => "gpgv_base_missing",
                _ => "gpgv_base_unsafe",
            },
        )?;
        match rfs::statat(&run, plan_id, rfs::AtFlags::SYMLINK_NOFOLLOW) {
            Err(Errno::NOENT) => {}
            Ok(_) => remove_owned(&run, plan_id, owner, group).map_err(|_| "gpgv_base_stale")?,
            Err(_) => return Err("gpgv_base_unsafe"),
        }
        let plan = make_checked(&run, plan_id, owner, group)?;
        let base = GpgvBase {
            run,
            plan_id: plan_id.to_string(),
            owner,
            group,
            path: run_dir.join(plan_id).join(GPGV_DIR),
        };
        make_checked(&plan, GPGV_DIR, owner, group)?;
        Ok(base)
    }
}

impl GpgvBase {
    /// Remove `<plan_id>` with everything `gpgv` left in it
    /// ([`remove_owned`]), giving each directory back to the base's owner
    /// and group first. A failure is the word [`CLEANUP_FAILED`].
    pub fn finish(mut self) -> Result<(), &'static str> {
        let id = std::mem::take(&mut self.plan_id);
        remove_owned(&self.run, &id, self.owner, self.group).map_err(|_| CLEANUP_FAILED)
    }
}

impl Drop for GpgvBase {
    /// The last net for a base not finished (an early return): the same
    /// removal as root, whose failure the next call finds as a stale
    /// base (`gpgv_base_stale`).
    fn drop(&mut self) {
        if !self.plan_id.is_empty() {
            let _ = remove_owned(&self.run, &self.plan_id, self.owner, self.group);
        }
    }
}

/// The word of a base that could not be removed.
pub const CLEANUP_FAILED: &str = "gpgv_base_cleanup_failed";
/// The deepest directory [`remove_owned`] enters below the one it removes.
pub const MAX_CLEANUP_DEPTH: usize = 8;
/// The most entries [`remove_owned`] removes in one call.
pub const MAX_CLEANUP_ENTRIES: usize = 4096;

/// Why [`remove_owned`] stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanupError {
    /// Deeper than [`MAX_CLEANUP_DEPTH`].
    TooDeep,
    /// More than [`MAX_CLEANUP_ENTRIES`] entries.
    TooMany,
    /// A call failed.
    Io,
}

/// Remove `name` below `dir` and everything in it, never following a
/// link (a link is removed itself), within [`MAX_CLEANUP_DEPTH`] and
/// [`MAX_CLEANUP_ENTRIES`].
///
/// The homes `gpgv` gets belong to root and are only readable by
/// [`GPGV_USER`], so it should leave nothing in them. This is the net
/// for a directory it made anyway, or one of an older layout that it
/// owns: the helper runs without `CAP_DAC_OVERRIDE`, so it may read and
/// search such a directory (`CAP_DAC_READ_SEARCH`) but not remove what
/// is in it. So each
/// directory, opened by descriptor with `O_NOFOLLOW` and checked to be
/// the directory just looked at, is first given to `owner` and `group`
/// (`fchown`, `CAP_CHOWN`) and mode `0700` (`fchmod`, as its owner now),
/// then its entries are removed, then the directory itself.
pub fn remove_owned(dir: &OwnedFd, name: &str, owner: u32, group: u32) -> Result<(), CleanupError> {
    use rustix::fs::AtFlags;
    use std::os::fd::{AsFd, BorrowedFd};
    fn rm(
        dir: BorrowedFd<'_>,
        name: &std::ffi::CStr,
        depth: usize,
        count: &mut usize,
        ids: (u32, u32),
    ) -> Result<(), CleanupError> {
        *count += 1;
        if *count > MAX_CLEANUP_ENTRIES {
            return Err(CleanupError::TooMany);
        }
        let st = rfs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| CleanupError::Io)?;
        if rfs::FileType::from_raw_mode(st.st_mode) != rfs::FileType::Directory {
            return rfs::unlinkat(dir, name, AtFlags::empty()).map_err(|_| CleanupError::Io);
        }
        if depth > MAX_CLEANUP_DEPTH {
            return Err(CleanupError::TooDeep);
        }
        let sub = rfs::openat(
            dir,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| CleanupError::Io)?;
        let again = rfs::fstat(&sub).map_err(|_| CleanupError::Io)?;
        if again.st_ino != st.st_ino || again.st_dev != st.st_dev {
            return Err(CleanupError::Io);
        }
        // The owner first (which may clear mode bits), then the mode.
        std::os::unix::fs::fchown(&sub, Some(ids.0), Some(ids.1)).map_err(|_| CleanupError::Io)?;
        rfs::fchmod(&sub, Mode::RWXU).map_err(|_| CleanupError::Io)?;
        let names = crate::store::names_of(&sub).map_err(|_| CleanupError::Io)?;
        for n in &names {
            rm(sub.as_fd(), n, depth + 1, count, ids)?;
        }
        rfs::unlinkat(dir, name, AtFlags::REMOVEDIR).map_err(|_| CleanupError::Io)
    }
    let c = std::ffi::CString::new(name).map_err(|_| CleanupError::Io)?;
    match rfs::statat(dir, c.as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) => return Ok(()),
        Err(_) => return Err(CleanupError::Io),
        Ok(_) => {}
    }
    let mut count = 0;
    rm(dir.as_fd(), &c, 0, &mut count, (owner, group))?;
    rfs::fsync(dir).map_err(|_| CleanupError::Io)
}

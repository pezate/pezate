// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The approvers' keys, `approval.signers` (`/etc/pezate/signers.d/` by
//! default), read the way the executor and the runner read them.
//!
//! The executor's reader (`list_trust_dir_in`) lives in its host crate,
//! which a root helper must not link. This is the same reading, written
//! on the checked opens the rollback host crate shares, used by the hold
//! helper and the diff-backup helper.
//!
//! - The configured directory must be strictly below `/etc/pezate`
//!   (`pezate-config` already refuses anything else); it is reached from
//!   the configuration directory (`config_dir`) one
//!   component at a time, with no link anywhere, and the base, every
//!   directory between and the directory itself must be owned by root and
//!   not writable by group or others.
//! - Every entry must be a regular file owned by root, not writable by
//!   group or others, at most [`MAX_TRUST_FILE`] bytes, with a name of
//!   `[A-Za-z0-9._-]`; at most [`MAX_TRUST_ENTRIES`] of them. Anything
//!   else refuses the whole read: skipping it would change what is
//!   trusted.
//! - A missing directory is no key at all: every signature is then
//!   refused (`signature_invalid`).

use std::os::fd::OwnedFd;

use rustix::fs::{self as rfs, FileType, Mode, OFlags};
use rustix::io::Errno;

use pezate_approval::Signer;
use pezate_rollback_host::config_file::{
    check_owner, components, from_errno, is_name, is_type, open_dir_from_root, open_file_in,
    read_limited, BELOW,
};

/// Most entries in the directory.
pub const MAX_TRUST_ENTRIES: usize = 256;
/// Largest key file, in bytes.
pub const MAX_TRUST_FILE: u64 = 64 * 1024;
/// The configuration directory the configured path is written under.
pub const CONFIGURED_BASE: &str = "/etc/pezate/";

/// Why the keys could not be read: a stable code only.
pub type Error = &'static str;

fn open_below(base: &str, rest: &[&str], owner: u32) -> Result<Option<OwnedFd>, Error> {
    let mut cur = match open_dir_from_root(base, owner) {
        Ok(fd) => fd,
        Err(e) if e.code == "not_found" => return Ok(None),
        Err(e) => return Err(e.code),
    };
    for comp in rest {
        let fd = match pezate_safe_open::openat2(
            &cur,
            *comp,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
            BELOW,
        ) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(None),
            Err(e) => return Err(from_errno(e).code),
        };
        let st = rfs::fstat(&fd).map_err(|e| from_errno(e).code)?;
        if !is_type(&st, FileType::Directory) {
            return Err("not_directory");
        }
        check_owner(&st, owner).map_err(|e| e.code)?;
        cur = fd;
    }
    Ok(Some(cur))
}

/// The keys of the directory `configured` (as in `pezate.toml`), read
/// below `config_dir` (`/etc/pezate` in production), every file owned by
/// `owner`.
pub fn read(config_dir: &str, configured: &str, owner: u32) -> Result<Vec<Signer>, Error> {
    let rest = configured
        .strip_prefix(CONFIGURED_BASE)
        .ok_or("outside_base")?;
    let rel = format!("/{rest}");
    let parts = components(&rel).map_err(|e| e.code)?;
    if parts.is_empty() {
        return Err("outside_base");
    }
    let Some(dir) = open_below(config_dir, &parts, owner)? else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    for entry in rfs::Dir::read_from(&dir).map_err(|e| from_errno(e).code)? {
        let entry = entry.map_err(|e| from_errno(e).code)?;
        let raw = entry.file_name().to_bytes();
        if raw == b"." || raw == b".." {
            continue;
        }
        let name = std::str::from_utf8(raw).map_err(|_| "bad_entry_name")?;
        if !is_name(name) {
            return Err("bad_entry_name");
        }
        names.push(name.to_string());
        if names.len() > MAX_TRUST_ENTRIES {
            return Err("too_many_entries");
        }
    }
    names.sort_unstable();
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let (fd, st) = open_file_in(&dir, &name, owner).map_err(|e| e.code)?;
        let bytes = read_limited(fd, st.st_size, MAX_TRUST_FILE).map_err(|e| e.code)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| "not_utf8")?;
        out.push(Signer::parse(&name, text).map_err(|e| e.code())?);
    }
    Ok(out)
}

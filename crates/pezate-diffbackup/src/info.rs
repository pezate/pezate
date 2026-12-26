// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The files dpkg keeps for each installed package in its database
//! directory (`/var/lib/dpkg/info/`): the file list (`.list`), the
//! conffiles list (`.conffiles`, deb-conffiles(5)), the triggers
//! (`.triggers`, deb-triggers(5)) and the maintainer scripts. A package
//! installed for one architecture may be named `<name>:<arch>.<ext>` or
//! `<name>.<ext>`; the first that is there is read.
//!
//! Every file is read without following a link, must be root's and not
//! writable by group or others, and is size-capped.

use std::collections::BTreeSet;
use std::os::fd::OwnedFd;
use std::path::Path;

use pezate_apt_index::fsread::{self, Problem};
use pezate_plan_input::boot;

/// The largest file list read (64 MiB).
pub const MAX_LIST: u64 = 64 * 1024 * 1024;
/// The largest conffiles list or triggers file read.
pub const MAX_SMALL: u64 = 1024 * 1024;
/// The maintainer scripts deb(5) and Debian Policy 6 name.
pub const SCRIPTS: &[&str] = &["preinst", "postinst", "prerm", "postrm"];

/// The database directory, open.
pub struct InfoDir {
    fd: OwnedFd,
    owner: u32,
}

impl InfoDir {
    /// Open `dir` (owned by `owner`, not writable by group or others).
    pub fn open(dir: &Path, owner: u32) -> Result<InfoDir, &'static str> {
        let fd = fsread::open_dir(dir, owner, None).map_err(|_| "info_dir")?;
        Ok(InfoDir { fd, owner })
    }

    /// The file `ext` of the package, `Ok(None)` when it has none.
    pub fn read(
        &self,
        name: &str,
        arch: &str,
        ext: &str,
        max: u64,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        if pezate_pkgver::check_name(pezate_pkgver::Format::Deb, name).is_err()
            || arch.is_empty()
            || !arch
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("bad_name");
        }
        for file in [format!("{name}:{arch}.{ext}"), format!("{name}.{ext}")] {
            match fsread::read_in(&self.fd, file.as_bytes(), self.owner, max) {
                Ok(b) => return Ok(Some(b)),
                Err(Problem::Missing) => {}
                Err(_) => return Err("info_unreadable"),
            }
        }
        Ok(None)
    }

    /// The conffile paths of the package. A list that cannot be read in
    /// full, or with a line that cannot be read, is an error.
    pub fn conffiles(&self, name: &str, arch: &str) -> Result<BTreeSet<String>, &'static str> {
        let Some(b) = self.read(name, arch, "conffiles", MAX_SMALL)? else {
            return Ok(BTreeSet::new());
        };
        let c = pezate_pkgdb::apt::read_conffiles(&b);
        if c.unreadable || c.unread > 0 {
            return Err("conffiles_unreadable");
        }
        // Compared with the `.deb`'s members in the form the tar reader
        // gives them ([`crate::debfile::normalise`]): a path written
        // another way would never match its member.
        if c.paths
            .iter()
            .any(|p| crate::debfile::normalise(p).as_deref() != Ok(p.as_str()))
        {
            return Err("conffile_path_form");
        }
        Ok(c.paths)
    }

    /// Whether the installed version has the maintainer script or the
    /// control file `ext`.
    pub fn has(&self, name: &str, arch: &str, ext: &str) -> Result<bool, &'static str> {
        Ok(self.read(name, arch, ext, MAX_LIST)?.is_some())
    }
}

/// The paths the installed initramfs builder's file triggers watch
/// (`interest*` lines with a path in the `.triggers` of
/// [`pezate_plan_input::boot`]'s builder packages). `arches` gives the
/// architectures each one is installed for. A triggers file of a shape
/// not known is an error: nothing can then be measured.
pub fn initramfs_interest(
    info: &InfoDir,
    installed: &dyn Fn(&str) -> Vec<String>,
) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    for tools in ["initramfs-tools", "initramfs-tools-core"] {
        for arch in installed(tools) {
            if let Some(b) = info.read(tools, &arch, "triggers", MAX_SMALL)? {
                let t = boot::parse_triggers(&b).map_err(|_| "triggers_malformed")?;
                out.extend(t.interest_paths);
            }
        }
    }
    Ok(out)
}

/// Whether the installed version of the package has a boot part: a line
/// of its file list under a boot directory, a boot loader input, an
/// initramfs-tools directory or an `interest` path, or triggers that
/// activate the initramfs builder (or of a shape not known). A missing
/// or unreadable list counts as a boot part (it cannot be measured).
pub fn installed_boot(info: &InfoDir, name: &str, arch: &str, interest: &[String]) -> bool {
    let list = match info.read(name, arch, "list", MAX_LIST) {
        Ok(Some(b)) => b,
        _ => return true,
    };
    for line in list.split(|b| *b == b'\n') {
        let path = String::from_utf8_lossy(line);
        if boot::path_class(&path).is_some() || interest.iter().any(|d| boot::under(d, &path)) {
            return true;
        }
    }
    match info.read(name, arch, "triggers", MAX_SMALL) {
        Ok(None) => false,
        Ok(Some(b)) => boot::parse_triggers(&b).map_or(true, |t| t.activates_initramfs),
        Err(_) => true,
    }
}

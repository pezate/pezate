// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The systemd services a Debian package ships, from dpkg's file list;
//! and whether the package has a boot part ([`package_boot_class`], gate 1
//! of the boot-part check), from the same list and its `.triggers`.
//!
//! Gate 1 can read only what dpkg keeps for the version installed now.
//! It does not see a hook that only the version being installed brings,
//! nor a maintainer script that runs `update-initramfs` directly; those
//! are left to gate 3 (the root helper compares the snapshot's
//! `/boot` with the current one before switching).
//!
//! The default health checks watch every `.service` unit of a package the
//! transaction upgrades, since Debian maintainer scripts restart their own
//! services. dpkg lists each package's files in
//! `/var/lib/dpkg/info/<package>.list`, or `<package>:<arch>.list` for a
//! `Multi-Arch: same` package. The units are the entries directly under
//! `/lib/systemd/system/` or `/usr/lib/systemd/system/` (both may be
//! listed after the `/usr` merge) that end in `.service`; templates
//! (`<name>@.service`) are skipped, since no instance is known from them.
//!
//! The list is read line by line, so memory stays flat however many files
//! the package has; the file must be dpkg's (a regular file, not reached
//! through a symlink at the last component, owned by the owner of the
//! dpkg database and not writable by group or others). Any error is a
//! code that is not a check verdict: the units could not be measured.

use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use pezate_exec::HostError;

/// Where dpkg keeps its file lists on a production machine.
pub const DPKG_INFO: &str = "/var/lib/dpkg/info";
/// The directories whose `.service` entries count as the package's units.
pub const UNIT_DIRS: &[&str] = &["/lib/systemd/system/", "/usr/lib/systemd/system/"];
/// Most units taken from one package (`too_many_package_units` beyond).
/// The `systemd` package itself ships about a hundred.
pub const MAX_PACKAGE_UNITS: usize = 512;
/// Longest line of a list, newline included (`dpkg_list_malformed`).
pub const MAX_LIST_LINE: u64 = 4097;
/// Most lines read from one list (`dpkg_list_too_large` beyond).
pub const MAX_LIST_LINES: u64 = 4_000_000;
/// Most bytes read from one list (`dpkg_list_too_large` beyond).
pub const MAX_LIST_BYTES: u64 = 512 * 1024 * 1024;

fn no(code: &'static str) -> HostError {
    HostError { code }
}

/// An architecture as dpkg names it: 1 to 32 lowercase letters, digits
/// and `-`.
pub(crate) fn is_arch(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The `.service` units package `name` ships, sorted, from its list in
/// `dir` (normally [`DPKG_INFO`]), which must be owned by `owner`.
/// `<name>:<arch>.list` is read when `arch` is given and it exists,
/// `<name>.list` otherwise.
pub fn package_units(
    dir: &Path,
    owner: u32,
    name: &str,
    arch: Option<&str>,
) -> Result<Vec<String>, HostError> {
    if pezate_pkgver::check_name(pezate_pkgver::Format::Deb, name).is_err() {
        return Err(no("bad_package_name"));
    }
    if arch.is_some_and(|a| !is_arch(a)) {
        return Err(no("bad_arch"));
    }
    let dirfd = open_dir(dir, owner)?;
    for file in &info_names(name, arch, "list") {
        match open_list(&dirfd, file, owner)? {
            Some(f) => return read_units(BufReader::new(f), LIMITS),
            None => continue,
        }
    }
    Err(no("dpkg_list_missing"))
}

/// `<name>:<arch>.<ext>` when `arch` is given, then `<name>.<ext>`.
pub(crate) fn info_names(name: &str, arch: Option<&str>, ext: &str) -> Vec<String> {
    let mut names = Vec::new();
    if let Some(a) = arch {
        names.push(format!("{name}:{a}.{ext}"));
    }
    names.push(format!("{name}.{ext}"));
    names
}

/// The packages that may carry the initramfs builder's file triggers
/// (the paths whose change rebuilds it). Which of the two holds the
/// `interest` lines on Ubuntu 24.04 is not confirmed, so both are read and
/// their paths joined. dracut's packages are read the same way (a
/// `.triggers` they do not have is the usual case).
pub const INITRAMFS_TOOLS: &[&str] = &[
    "initramfs-tools",
    "initramfs-tools-core",
    "dracut",
    "dracut-core",
];

/// Gate 1 of the boot-part check ([`pezate_exec::boot`]): the class of the first boot part
/// the installed version of package `name` has, from its list in `dir`
/// (as [`package_units`] reads it), or `None`.
///
/// - A line under a boot directory or a file the next `update-grub`
///   reads ([`pezate_exec::boot::path_class`]) ends the read with that
///   class.
/// - Otherwise the package is [`pezate_exec::boot::INITRAMFS_HOOK`] when
///   a line is under an initramfs-tools or dracut directory or under a path of
///   the file triggers of [`INITRAMFS_TOOLS`] (`interest*` lines with a
///   path),
///   or when its own `.triggers` activates `update-initramfs`, or has a
///   shape that is not known.
///
/// A list that is missing or cannot be read, or initramfs-tools'
/// triggers that cannot be read, is an error (the caller refuses with
/// `files_unknown`). A missing `.triggers` is the usual case.
pub fn package_boot_class(
    dir: &Path,
    owner: u32,
    name: &str,
    arch: Option<&str>,
) -> Result<Option<&'static str>, HostError> {
    use pezate_exec::boot;
    if pezate_pkgver::check_name(pezate_pkgver::Format::Deb, name).is_err() {
        return Err(no("bad_package_name"));
    }
    if arch.is_some_and(|a| !is_arch(a)) {
        return Err(no("bad_arch"));
    }
    let dirfd = open_dir(dir, owner)?;
    let mut interest = Vec::new();
    for tools in INITRAMFS_TOOLS {
        match read_triggers(&dirfd, owner, tools, None)? {
            None => {}
            Some(Ok(t)) => interest.extend(t.interest_paths),
            Some(Err(_)) => return Err(no("dpkg_triggers_malformed")),
        }
    }
    let mut list = None;
    for file in &info_names(name, arch, "list") {
        if let Some(f) = open_list(&dirfd, file, owner)? {
            list = Some(f);
            break;
        }
    }
    let list = list.ok_or(no("dpkg_list_missing"))?;
    let mut hook = false;
    let mut found = None;
    for_each_line(BufReader::new(list), LIMITS, |line| {
        // The directories are ASCII: a name that is not UTF-8 is matched
        // on its readable prefix, never skipped.
        let path = String::from_utf8_lossy(line);
        let path = path.as_ref();
        match boot::path_class(path) {
            Some(c) if c != boot::INITRAMFS_HOOK => {
                found = Some(c);
                return Ok(true);
            }
            Some(_) => hook = true,
            None => hook |= interest.iter().any(|d| boot::under(d, path)),
        }
        Ok(false)
    })?;
    if found.is_some() {
        return Ok(found);
    }
    hook |= match read_triggers(&dirfd, owner, name, arch)? {
        None => false,
        Some(Ok(t)) => t.activates_initramfs,
        // Present and not of a known shape: a match (closing side).
        Some(Err(_)) => true,
    };
    Ok(hook.then_some(boot::INITRAMFS_HOOK))
}

/// A package's `.triggers`, parsed; `None` when it has none.
#[allow(clippy::type_complexity)]
fn read_triggers(
    dirfd: &rustix::fd::OwnedFd,
    owner: u32,
    name: &str,
    arch: Option<&str>,
) -> Result<
    Option<Result<pezate_exec::boot::Triggers, pezate_exec::boot::TriggersMalformed>>,
    HostError,
> {
    for file in &info_names(name, arch, "triggers") {
        let f = match open_list(dirfd, file, owner) {
            Ok(Some(f)) => f,
            Ok(None) => continue,
            // There, but not dpkg's own regular file.
            Err(_) => return Ok(Some(Err(pezate_exec::boot::TriggersMalformed))),
        };
        let mut buf = Vec::new();
        f.take(pezate_exec::boot::MAX_TRIGGERS as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| no("dpkg_triggers_unreadable"))?;
        return Ok(Some(pezate_exec::boot::parse_triggers(&buf)));
    }
    Ok(None)
}

pub(crate) fn open_dir(dir: &Path, owner: u32) -> Result<rustix::fd::OwnedFd, HostError> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::DIRECTORY;
    let fd = rustix::fs::open(dir, flags, Mode::empty()).map_err(|_| no("dpkg_info_unreadable"))?;
    let st = rustix::fs::fstat(&fd).map_err(|_| no("dpkg_info_unreadable"))?;
    if st.st_uid != owner || st.st_mode & 0o022 != 0 {
        return Err(no("dpkg_info_writable_by_others"));
    }
    Ok(fd)
}

/// Open one list in `dirfd`; `None` when it does not exist.
pub(crate) fn open_list(
    dirfd: &rustix::fd::OwnedFd,
    file: &str,
    owner: u32,
) -> Result<Option<std::fs::File>, HostError> {
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    let flags =
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NOCTTY | OFlags::NONBLOCK;
    let fd = match rustix::fs::openat(dirfd, file, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(no("dpkg_list_not_regular")),
        Err(_) => return Err(no("dpkg_list_unreadable")),
    };
    let st = rustix::fs::fstat(&fd).map_err(|_| no("dpkg_list_unreadable"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(no("dpkg_list_not_regular"));
    }
    if st.st_uid != owner || st.st_mode & 0o022 != 0 {
        return Err(no("dpkg_list_writable_by_others"));
    }
    Ok(Some(std::fs::File::from(fd)))
}

/// How much of a list is read (the tests use smaller ones).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    line: u64,
    lines: u64,
    total: u64,
    units: usize,
}

pub(crate) const LIMITS: Limits = Limits {
    line: MAX_LIST_LINE,
    lines: MAX_LIST_LINES,
    total: MAX_LIST_BYTES,
    units: MAX_PACKAGE_UNITS,
};

/// The unit a list line names, if it is a service directly in a unit
/// directory and not a template. A unit name that is not a plain one
/// (`bad_package_unit_name`) is refused rather than skipped, so that no
/// service is left out unseen.
pub(crate) fn unit_of(line: &[u8]) -> Result<Option<String>, HostError> {
    let Some(rest) = UNIT_DIRS
        .iter()
        .find_map(|d| line.strip_prefix(d.as_bytes()))
    else {
        return Ok(None);
    };
    // Drop-in directories and `.wants` links are below the directory.
    if rest.contains(&b'/') || !rest.ends_with(b".service") || rest.ends_with(b"@.service") {
        return Ok(None);
    }
    let name = std::str::from_utf8(rest).map_err(|_| no("bad_package_unit_name"))?;
    pezate_plan_model::check_unit_name(name).map_err(|_| no("bad_package_unit_name"))?;
    Ok(Some(name.to_string()))
}

fn read_units<R: BufRead>(r: R, limits: Limits) -> Result<Vec<String>, HostError> {
    let mut out = std::collections::BTreeSet::new();
    for_each_line(r, limits, |text| {
        if let Some(u) = unit_of(text)? {
            out.insert(u);
            if out.len() > limits.units {
                return Err(no("too_many_package_units"));
            }
        }
        Ok(false)
    })?;
    Ok(out.into_iter().collect())
}

/// Each line of a list, without its newline, within `limits`, until `f`
/// says to stop (`Ok(true)`) or the end.
pub(crate) fn for_each_line<R: BufRead>(
    mut r: R,
    limits: Limits,
    mut f: impl FnMut(&[u8]) -> Result<bool, HostError>,
) -> Result<(), HostError> {
    let mut line = Vec::new();
    let mut total: u64 = 0;
    let mut count: u64 = 0;
    loop {
        line.clear();
        let n = (&mut r)
            .take(limits.line + 1)
            .read_until(b'\n', &mut line)
            .map_err(|_| no("dpkg_list_unreadable"))?;
        if n == 0 {
            return Ok(());
        }
        if n as u64 > limits.line {
            return Err(no("dpkg_list_malformed"));
        }
        total += n as u64;
        count += 1;
        if total > limits.total || count > limits.lines {
            return Err(no("dpkg_list_too_large"));
        }
        let text = line.strip_suffix(b"\n").unwrap_or(&line);
        if f(text)? {
            return Ok(());
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn me() -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().uid()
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

    fn dir(tag: &str) -> TmpDir {
        let d = std::env::temp_dir().join(format!("pezate-pkgunits-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        TmpDir(d)
    }

    fn write(p: &Path, s: &str) {
        std::fs::write(p, s).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    const NGINX: &str = "/.\n/lib\n/lib/systemd\n/lib/systemd/system\n\
        /lib/systemd/system/nginx.service\n\
        /usr/lib/systemd/system/nginx.service\n\
        /usr/lib/systemd/system/nginx-debug.service\n\
        /lib/systemd/system/nginx@.service\n\
        /lib/systemd/system/nginx.socket\n\
        /lib/systemd/system/nginx.service.d/override.conf\n\
        /lib/systemd/system/multi-user.target.wants/nginx.service\n\
        /etc/systemd/system/nginx-local.service\n\
        /usr/sbin/nginx\n";

    #[test]
    fn services_of_a_package() {
        let d = dir("list");
        write(&d.join("nginx-core.list"), NGINX);
        let got = package_units(&d, me(), "nginx-core", Some("amd64")).unwrap();
        // Templates, sockets, drop-ins, .wants links and units outside the
        // package directories are left out; both merged paths count once.
        assert_eq!(got, vec!["nginx-debug.service", "nginx.service"]);
        // Multi-Arch: same: the architecture's list comes first.
        write(
            &d.join("libfoo1:amd64.list"),
            "/lib/systemd/system/foo.service\n",
        );
        write(
            &d.join("libfoo1.list"),
            "/lib/systemd/system/other.service\n",
        );
        assert_eq!(
            package_units(&d, me(), "libfoo1", Some("amd64")).unwrap(),
            vec!["foo.service"]
        );
        assert_eq!(
            package_units(&d, me(), "libfoo1", None).unwrap(),
            vec!["other.service"]
        );
        // No list at all.
        assert_eq!(
            package_units(&d, me(), "nosuch", Some("amd64"))
                .unwrap_err()
                .code,
            "dpkg_list_missing"
        );
        // Names are checked before they become file names.
        for (n, a, code) in [
            ("../x", None, "bad_package_name"),
            ("nginx", Some("../x"), "bad_arch"),
            ("nginx", Some(""), "bad_arch"),
        ] {
            assert_eq!(package_units(&d, me(), n, a).unwrap_err().code, code);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_list_must_be_dpkg_s() {
        let d = dir("owner");
        let p = d.join("nginx.list");
        write(&p, NGINX);
        let other = me().wrapping_add(1);
        assert_eq!(
            package_units(&d, other, "nginx", None).unwrap_err().code,
            "dpkg_info_writable_by_others"
        );
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            package_units(&d, me(), "nginx", None).unwrap_err().code,
            "dpkg_list_writable_by_others"
        );
        std::fs::remove_file(&p).unwrap();
        let real = d.join("real");
        write(&real, NGINX);
        std::os::unix::fs::symlink(&real, &p).unwrap();
        assert_eq!(
            package_units(&d, me(), "nginx", None).unwrap_err().code,
            "dpkg_list_not_regular"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn limits() {
        let small = Limits {
            line: 64,
            lines: 4,
            total: 1024,
            units: 2,
        };
        let read = |s: &str| read_units(s.as_bytes(), small);
        assert_eq!(
            read("/lib/systemd/system/a.service\n/lib/systemd/system/b.service\n").unwrap(),
            vec!["a.service", "b.service"]
        );
        assert_eq!(
            read("/lib/systemd/system/a.service\n/lib/systemd/system/b.service\n/lib/systemd/system/c.service\n")
                .unwrap_err()
                .code,
            "too_many_package_units"
        );
        assert_eq!(
            read("/a\n/b\n/c\n/d\n/e\n").unwrap_err().code,
            "dpkg_list_too_large"
        );
        let long = format!("/{}\n", "x".repeat(80));
        assert_eq!(read(&long).unwrap_err().code, "dpkg_list_malformed");
        // A unit name that is not a plain one is refused, not skipped.
        assert_eq!(
            read("/lib/systemd/system/a\\x2db.service\n")
                .unwrap_err()
                .code,
            "bad_package_unit_name"
        );
        assert_eq!(
            read_units(&b"/lib/systemd/system/\xff.service\n"[..], small)
                .unwrap_err()
                .code,
            "bad_package_unit_name"
        );
        // No newline at the end, and an empty list.
        assert_eq!(
            read("/lib/systemd/system/a.service").unwrap(),
            vec!["a.service"]
        );
        assert!(read("").unwrap().is_empty());
    }

    #[test]
    fn boot_classes_of_a_package() {
        use pezate_exec::boot;
        let d = dir("boot");
        let class = |name: &str, arch: Option<&str>| package_boot_class(&d, me(), name, arch);
        write(&d.join("nginx-core.list"), NGINX);
        assert_eq!(class("nginx-core", None).unwrap(), None);
        write(
            &d.join("linux-modules-x.list"),
            "/.\n/lib\n/lib/modules\n/lib/modules/6.8.0-49-generic/kernel/x.ko\n",
        );
        assert_eq!(
            class("linux-modules-x", None).unwrap(),
            Some(boot::BOOT_PATH)
        );
        write(&d.join("grubcfg.list"), "/.\n/etc/grub.d/42_x\n");
        assert_eq!(class("grubcfg", None).unwrap(), Some(boot::BOOT_CONFIG));
        // A boot path wins over a hook seen first.
        write(
            &d.join("both.list"),
            "/usr/share/initramfs-tools/hooks/both\n/boot/both\n",
        );
        assert_eq!(class("both", None).unwrap(), Some(boot::BOOT_PATH));
        // A hook by its files.
        write(
            &d.join("hook:amd64.list"),
            "/.\n/usr/share/initramfs-tools/hooks/hook\n",
        );
        assert_eq!(
            class("hook", Some("amd64")).unwrap(),
            Some(boot::INITRAMFS_HOOK)
        );
        // A hook by its own triggers; a triggers file of another shape
        // counts as a hook.
        write(&d.join("trig.list"), "/usr/bin/trig\n");
        assert_eq!(class("trig", None).unwrap(), None);
        write(
            &d.join("trig.triggers"),
            "activate-noawait update-initramfs\n",
        );
        assert_eq!(class("trig", None).unwrap(), Some(boot::INITRAMFS_HOOK));
        write(&d.join("trig.triggers"), "nonsense here now\n");
        assert_eq!(class("trig", None).unwrap(), Some(boot::INITRAMFS_HOOK));
        write(&d.join("trig.triggers"), "activate-noawait ldconfig\n");
        assert_eq!(class("trig", None).unwrap(), None);
        // A file under a path initramfs-tools is interested in.
        write(&d.join("lib.list"), "/usr/lib/watched/lib.so\n");
        assert_eq!(class("lib", None).unwrap(), None);
        write(
            &d.join("initramfs-tools.triggers"),
            "interest-noawait update-initramfs\ninterest-noawait /usr/lib/watched\n",
        );
        assert_eq!(class("lib", None).unwrap(), Some(boot::INITRAMFS_HOOK));
        // initramfs-tools' triggers of an unknown shape: not known.
        write(&d.join("initramfs-tools.triggers"), "bad\n");
        assert!(class("lib", None).is_err());
        std::fs::remove_file(d.join("initramfs-tools.triggers")).unwrap();
        assert_eq!(class("lib", None).unwrap(), None);
        // The same from initramfs-tools-core's triggers (which of
        // the two holds them is not confirmed).
        write(
            &d.join("initramfs-tools-core.triggers"),
            "interest-noawait /usr/lib/watched\n",
        );
        assert_eq!(class("lib", None).unwrap(), Some(boot::INITRAMFS_HOOK));
        std::fs::remove_file(d.join("initramfs-tools-core.triggers")).unwrap();
        // A missing or unreadable list is an error (files_unknown).
        assert_eq!(class("absent", None).unwrap_err().code, "dpkg_list_missing");
        write(&d.join("open.list"), "/usr/bin/open\n");
        std::fs::set_permissions(d.join("open.list"), std::fs::Permissions::from_mode(0o666))
            .unwrap();
        assert!(class("open", None).is_err());
        assert!(class("../x", None).is_err());
        // A name that is not UTF-8 is still matched on its prefix.
        std::fs::write(d.join("raw.list"), b"/boot/\xff\n").unwrap();
        std::fs::set_permissions(d.join("raw.list"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
        assert_eq!(class("raw", None).unwrap(), Some(boot::BOOT_PATH));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn real_lists_if_present() {
        let d = Path::new(DPKG_INFO);
        if std::fs::symlink_metadata(d.join("systemd.list")).is_err() {
            return;
        }
        let units = package_units(d, 0, "systemd", None).unwrap();
        assert!(units
            .iter()
            .all(|u| u.ends_with(".service") && !u.ends_with("@.service")));
    }
}

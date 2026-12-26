// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Written from deb-triggers(5), dracut(8), dracut.conf(5) and
//! kernel-install(8) only.
//!
//! Which package names, paths and triggers touch a boot part, without
//! I/O: the tables and rules shared by the executor's gate 1 and the
//! diff-backup helper.
//!
//! Paths are compared in their merged-`/usr` form ([`usr_form`]): after
//! the `/usr` merge `/lib`, `/bin` and `/sbin` (and the `/lib32`,
//! `/lib64`, `/libx32` variants) are links into `/usr`, so a package may
//! spell a file either way (dpkg's lists and a `.deb`'s archive keep the
//! package's own spelling). `./lib/grub/x` is therefore under
//! `/usr/lib/grub` as much as `/usr/lib/grub/x` is.

/// The classes of [`name_class`].
pub const KERNEL: &str = "kernel";
/// A boot loader.
pub const BOOT_LOADER: &str = "boot_loader";
/// shim and the MOK tool.
pub const SHIM: &str = "shim";
/// CPU microcode.
pub const MICROCODE: &str = "microcode";
/// Firmware and the Secure Boot databases.
pub const FIRMWARE: &str = "firmware";
/// The tools that build the initramfs.
pub const INITRAMFS_GENERATOR: &str = "initramfs_generator";
/// The classes of [`path_class`]: a file under a boot directory.
pub const BOOT_PATH: &str = "boot_path";
/// A file the next `update-grub` reads.
pub const BOOT_CONFIG: &str = "boot_config";
/// A package that makes the initramfs be built again (its files under an
/// initramfs-tools or dracut directory, or its triggers); refused too.
pub const INITRAMFS_HOOK: &str = "initramfs_hook";

/// The class of a package by its name alone, whatever the version
/// (the kernel name patterns, plus `grub`, `grub2`, `shim-*` and the versioned
/// dkms names such as `nvidia-dkms-535`, on the closing side).
/// `linux-firmware` is firmware, not a kernel.
/// Measured on Ubuntu 24.04 only: measure again when a release is added
/// to the boot gates' distribution table.
pub fn name_class(name: &str) -> Option<&'static str> {
    let any = |pats: &[&str]| pats.iter().any(|p| matches(p, name));
    if any(&["linux-firmware", "secureboot-db", "fwupd-signed"]) {
        Some(FIRMWARE)
    } else if any(&["linux-*", "dkms", "*-dkms", "*-dkms-*"]) {
        Some(KERNEL)
    } else if any(&["grub", "grub-*", "grub2", "grub2-*", "systemd-boot*"]) {
        Some(BOOT_LOADER)
    } else if any(&["shim", "shim-*", "mokutil"]) {
        Some(SHIM)
    } else if any(&["intel-microcode", "amd64-microcode"]) {
        Some(MICROCODE)
    } else if any(&[
        "initramfs-tools*",
        "busybox-initramfs",
        "cryptsetup-initramfs",
        "dracut*",
        "klibc-utils",
    ]) {
        Some(INITRAMFS_GENERATOR)
    } else {
        None
    }
}

/// A name pattern: exact, `prefix*`, `*suffix`, or `*part*`.
fn matches(pat: &str, name: &str) -> bool {
    if let Some(p) = pat.strip_prefix('*').and_then(|p| p.strip_suffix('*')) {
        name.contains(p)
    } else if let Some(p) = pat.strip_suffix('*') {
        name.starts_with(p)
    } else if let Some(s) = pat.strip_prefix('*') {
        name.ends_with(s)
    } else {
        name == pat
    }
}

/// The directories whose files are boot parts ([`BOOT_PATH`]). Each is
/// compared in its merged-`/usr` form, so `/lib/modules` and
/// `/usr/lib/modules` are one entry in effect; both stay listed as
/// written. `/efi` is where an EFI system partition may be mounted,
/// `/etc/kernel-img.conf` the kernel packages' hook configuration and
/// `/usr/lib/linux` where kernel packages keep files for their hooks.
pub const BOOT_DIRS: &[&str] = &[
    "/boot",
    "/efi",
    "/lib/modules",
    "/usr/lib/modules",
    "/usr/lib/grub",
    "/usr/lib/shim",
    "/lib/firmware",
    "/usr/lib/firmware",
    "/etc/kernel",
    "/etc/kernel-img.conf",
    "/usr/lib/kernel",
    "/usr/lib/linux",
    "/usr/lib/systemd/boot",
    "/etc/initramfs/post-update.d",
];
/// The files and directories the next `update-grub` reads
/// ([`BOOT_CONFIG`]).
pub const BOOT_CONFIG_DIRS: &[&str] = &[
    "/etc/default/grub",
    "/etc/default/grub.d",
    "/etc/grub.d",
    "/usr/share/grub",
];
/// The directories of the initramfs builders' hooks and configuration
/// ([`INITRAMFS_HOOK`]): initramfs-tools', and dracut's (its modules and
/// configuration directories under `/usr/lib/dracut`, `/etc/dracut.conf`
/// and `/etc/dracut.conf.d`, as named in dracut(8) and dracut.conf(5)).
/// `/etc/initramfs/post-update.d` is a boot directory instead, and so are
/// kernel-install(8)'s plugin directories (`/usr/lib/kernel/install.d`,
/// `/etc/kernel/install.d`) and the kernel hook directories
/// (`/etc/kernel/{pre,post}{inst,rm}.d`), under `/usr/lib/kernel` and
/// `/etc/kernel` in [`BOOT_DIRS`].
/// Measured on Ubuntu 24.04 only: measure again when a release is added
/// to the boot gates' distribution table.
pub const INITRAMFS_DIRS: &[&str] = &[
    "/usr/share/initramfs-tools",
    "/etc/initramfs-tools",
    "/etc/initramfs",
    "/usr/lib/dracut",
    "/etc/dracut.conf",
    "/etc/dracut.conf.d",
];

/// The top directories the `/usr` merge turned into links into `/usr`.
pub const MERGED_TOPS: &[&str] = &["bin", "sbin", "lib", "lib32", "lib64", "libx32"];

/// `path` in its merged-`/usr` form: `/lib/x` is `/usr/lib/x`, `/bin` is
/// `/usr/bin`; any other path is itself.
pub fn usr_form(path: &str) -> std::borrow::Cow<'_, str> {
    let top = path
        .strip_prefix('/')
        .map(|r| r.split('/').next().unwrap_or(""));
    match top {
        Some(t) if MERGED_TOPS.contains(&t) => std::borrow::Cow::Owned(format!("/usr{path}")),
        _ => std::borrow::Cow::Borrowed(path),
    }
}

/// Whether `path` is `dir` itself or below it (whole components), both
/// in their merged-`/usr` form ([`usr_form`]).
pub fn under(dir: &str, path: &str) -> bool {
    let (dir, path) = (usr_form(dir), usr_form(path));
    path.strip_prefix(dir.as_ref())
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The class of one line of a dpkg file list or one archive member:
/// [`BOOT_PATH`], [`BOOT_CONFIG`] or [`INITRAMFS_HOOK`]. A directory's
/// own line counts (closing side).
pub fn path_class(path: &str) -> Option<&'static str> {
    if BOOT_DIRS.iter().any(|d| under(d, path)) {
        Some(BOOT_PATH)
    } else if BOOT_CONFIG_DIRS.iter().any(|d| under(d, path)) {
        Some(BOOT_CONFIG)
    } else if INITRAMFS_DIRS.iter().any(|d| under(d, path)) {
        Some(INITRAMFS_HOOK)
    } else {
        None
    }
}

/// The trigger initramfs-tools builds the initramfs on.
pub const INITRAMFS_TRIGGER: &str = "update-initramfs";

/// A dpkg `.triggers` file, read for what gate 1 needs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Triggers {
    /// The package activates [`INITRAMFS_TRIGGER`].
    pub activates_initramfs: bool,
    /// The paths of its file triggers (`interest*` with a path).
    pub interest_paths: Vec<String>,
}

/// Most bytes of a `.triggers` file read.
pub const MAX_TRIGGERS: usize = 64 * 1024;

/// A `.triggers` file of a shape [`parse_triggers`] does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TriggersMalformed;

/// Parse a `.triggers` file (deb-triggers(5)): `#` comments and empty
/// lines, otherwise a directive (`interest`, `interest-await`,
/// `interest-noawait`, `activate`, `activate-await`, `activate-noawait`)
/// and one name. Any other shape is `Err` (the caller counts it as a
/// match).
pub fn parse_triggers(bytes: &[u8]) -> Result<Triggers, TriggersMalformed> {
    if bytes.len() > MAX_TRIGGERS {
        return Err(TriggersMalformed);
    }
    let s = std::str::from_utf8(bytes).map_err(|_| TriggersMalformed)?;
    let mut t = Triggers::default();
    for line in s.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.chars().any(char::is_control) {
            return Err(TriggersMalformed);
        }
        let mut words = line.split_whitespace();
        let (Some(directive), Some(name), None) = (words.next(), words.next(), words.next()) else {
            return Err(TriggersMalformed);
        };
        match directive {
            "activate" | "activate-await" | "activate-noawait" => {
                t.activates_initramfs |= name == INITRAMFS_TRIGGER;
            }
            "interest" | "interest-await" | "interest-noawait" => {
                if name.starts_with('/') {
                    t.interest_paths
                        .push(name.trim_end_matches('/').to_string());
                }
            }
            _ => return Err(TriggersMalformed),
        }
    }
    Ok(t)
}

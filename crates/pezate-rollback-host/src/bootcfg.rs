// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the boot configuration for whether it pins the subvolume of
//! `/`: pure functions over the bytes of each file, with no I/O.
//! Shared by the executor's check before a plan (gate 1) and the root
//! rollback helper's check just before the switch (gate 2); the files are
//! read with [`crate::bootfiles`].
//!
//! GRUB's `10_linux` adds `rootflags=subvol=<path>` whenever `/` is a
//! btrfs subvolume other than the top level, and the next boot then opens
//! that subvolume whatever the default subvolume says: switching the
//! default (the rollback) would not take effect. Each reader below
//! answers `Ok` only for the one shape v1 accepts, and a [`Finding`]
//! otherwise: a pin ([`PINNED`]), or a shape it does not know or cannot
//! read ([`UNKNOWN`]). Anything unknown is refused, never read as "no
//! pin".
//!
//! # The pin rule (every source)
//!
//! A mount option list pins when `subvol` appears anywhere in it
//! (`subvol=@`, `subvol=/@`, `subvolid=256`, an empty `subvol=`,
//! `subvol=/`, and an item after a space in a quoted value). Every
//! `rootflags=` is looked at, not only the last.
//!
//! # The sources
//!
//! - [`check_cmdline`]: `/proc/cmdline` (gate 1 only): at most
//!   [`MAX_CMDLINE`] bytes, one line, split as the kernel splits it
//!   (double quotes group, and are taken off the argument and its value);
//!   an unclosed or stray quote or a control character is unknown. It
//!   must start with `BOOT_IMAGE=` (booted by GRUB); a `root=` whose value
//!   starts with `PARTUUID=` is unknown `force_partuuid` (booted by
//!   PARTUUID, as `GRUB_FORCE_PARTUUID` makes GRUB boot).
//! - [`check_fstab`]: exactly one line for `/`, of type `btrfs`; its
//!   options by the pin rule.
//! - [`check_grub_cfg`]: every `linux` and `linuxefi` command, also after
//!   `if`, `elif`, `while`, `until` and `!`; only the variable
//!   `$vt_handoff` is allowed there, and every assignment to `vt_handoff`
//!   must be empty or `vt.handoff=<digits>`; a command name with a quote,
//!   `$`, `\` or brace, `eval`, `module*`, `multiboot*`, `xen_*`,
//!   `load_env` with arguments, `blscfg`, any include but `41_custom`'s,
//!   and an unknown `linux*` command are unknown; `root=PARTUUID=` in a
//!   `linux` command is unknown `force_partuuid`, as in the files below
//!   (a `grub.cfg` written before `GRUB_FORCE_PARTUUID` was removed and
//!   `update-grub` run again).
//! - [`parse_esp_grub_cfg`]: the ESP's `EFI/*/grub.cfg`, exactly
//!   `search.fs_uuid`, `set prefix=` and `configfile` (gate 2 only).
//! - [`check_grubenv`]: GRUB's 1024-byte environment block, with only
//!   the keys of the distribution's list ([`Distro::grubenv_keys`]).
//! - [`check_default_grub`]: `/etc/default/grub` and
//!   `/etc/default/grub.d/*.cfg`, searched as text (never run): any
//!   `subvol`, comments included, pins at the next `update-grub`; any
//!   `GRUB_FORCE_PARTUUID`, comments included, is unknown
//!   `force_partuuid`.
//! - [`check_initramfs_conf`]: initramfs-tools' `initramfs.conf` and
//!   `conf.d/*`, the same way (`ROOTFLAGS`).
//! - [`check_grub_d_names`], [`check_40_custom`], [`check_41_custom`],
//!   [`check_01_track_initrdless_boot_fallback`]: `/etc/grub.d` holds
//!   only the stock scripts, `40_custom` adds nothing, and the cloud
//!   image's `01_track_initrdless_boot_fallback` has the known size and
//!   SHA-256.
//! - [`distro_of_os_release`], [`parse_boot_mounts`], [`check_subvolumes`]
//!   and [`expected_prefix`]: the facts the checks are compared with.
//!
//! # The distributions
//!
//! [`DISTROS`] is the one table of the distributions the gates know,
//! chosen by os-release's `ID` and `VERSION_ID` ([`distro_of_os_release`]).
//! os-release is read by the security-update gate's own reader
//! ([`pezate_apt_index::distro_of_os_release`]), so both name a host the
//! same way: `ID`, `VERSION_ID` and `VERSION_CODENAME` each exactly once,
//! compared exactly (os-release(5): `ID` is a lowercase identifier, so
//! `Debian` is no row; `ID_LIKE` is not used), and only a release that
//! gate knows. A row then accepts only the releases its values were
//! measured on ([`Distro::version_ids`]); any other release it knows is
//! [`RELEASE_NOT_MEASURED`]. A row names the ESP directory its GRUB is
//! installed in (`EFI/<esp_dir>`, the GRUB manual's `--bootloader-id`)
//! and the values measured on that distribution's images. A value not
//! measured yet is `None` or `false`, and the check that needs it refuses
//! with a detail of its own ending in `_not_measured` (or
//! [`ESP_DISTRO_CFG_MISSING`]), never an empty list that passes. Ubuntu's
//! row holds the values measured on Ubuntu 24.04 images, and accepts
//! `VERSION_ID=24.04` only. Debian's row has only its ESP directory: nothing of `/etc/grub.d` is measured, so every
//! Debian host is refused ([`GRUB_D_NOT_MEASURED`]) until its images are.
//!
//! # Known limits
//!
//! - The `force_partuuid` search of [`check_default_grub`] is a plain
//!   text search for `GRUB_FORCE_PARTUUID`. A name split by shell quoting
//!   (`GRUB_FORCE_"PARTUUID"=...`, `GRUB_FORCE_''PARTUUID`) is not
//!   caught. Only root can write those files. Gate 2 still refuses the
//!   `root=PARTUUID=` that such a setting puts into `grub.cfg` at the
//!   next `update-grub` ([`check_grub_cfg`]).

use pezate_rollback_core::subvol::RootSubvolume;

use crate::mountinfo;

/// The boot configuration pins the subvolume of `/`, or `/` is not the
/// top level (the next `update-grub` pins it): switching the default
/// would not change what the next boot opens.
pub const PINNED: &str = pezate_rollback_core::boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED;
/// The boot configuration is not the one shape accepted, or could not be
/// read.
pub const UNKNOWN: &str = pezate_rollback_core::boot::ROLLBACK_BOOT_CONFIG_UNKNOWN;
/// The mounted `/` is not the default subvolume, or the default is not
/// the top level (gate 2 only: reading the default needs root).
pub const ROOT_NOT_DEFAULT: &str = "root_not_default";

/// Every detail of [`PINNED`].
pub const PINNED_DETAILS: &[&str] = &[
    "cmdline",
    "fstab",
    "grub_cfg",
    "grubenv",
    "default_grub",
    "initramfs",
    "grub_d",
    pezate_rollback_core::boot::NEXT_UPDATE_PINS,
];
/// The detail of [`UNKNOWN`] on a host that has dracut
/// ([`crate::bootfiles::dracut_host`]): its configuration (its
/// `kernel_cmdline`, dracut.conf(5)) could pin the subvolume of `/` and is
/// not read yet, so the pin check cannot be told.
pub const DRACUT: &str = "dracut";
/// Every detail of [`UNKNOWN`].
pub const UNKNOWN_DETAILS: &[&str] = &[
    "os",
    "arch",
    "bios",
    "not_grub",
    "systemd_boot",
    "efivars_unreadable",
    "other_loader",
    "separate_boot",
    "boot_mount",
    "mountinfo",
    "root_uuid",
    "esp_not_mounted",
    "esp_unreadable",
    "esp_timeout",
    "esp_grub_cfg_missing",
    "esp_fallback_grub_without_cfg",
    "esp_image_too_large",
    "grub_prefix",
    "grub_prefix_uuid",
    "grub_prefix_path",
    "grub_cfg_unreadable",
    "grub_cfg_too_large",
    "grub_cfg_variable",
    "grub_cfg_quoting",
    "grub_cfg_include",
    "grub_cfg_unknown_command",
    "grub_cfg_no_linux",
    "blscfg",
    "custom_cfg",
    "grubenv",
    "fstab_root",
    "fstab_unreadable",
    "default_grub_unreadable",
    "force_partuuid",
    "initramfs_unreadable",
    DRACUT,
    "grub_d_unknown",
    "grub_d_custom",
    "cmdline_unparsable",
    GRUB_D_NOT_MEASURED,
    GRUB_D_CUSTOM_NOT_MEASURED,
    GRUBENV_NOT_MEASURED,
    LOADER_INFO_NOT_MEASURED,
    ESP_DISTRO_CFG_MISSING,
    ESP_FALLBACK_GRUB_NOT_MEASURED,
    RELEASE_NOT_MEASURED,
];
/// [`UNKNOWN`]: os-release names a distribution of [`DISTROS`], and its
/// `VERSION_ID` is not one of the releases its row's values were
/// measured on ([`Distro::version_ids`]).
pub const RELEASE_NOT_MEASURED: &str = "release_not_measured";
/// [`UNKNOWN`]: the distribution has no measured list of the names of
/// `/etc/grub.d` ([`Distro::grub_d_names`] is `None`).
pub const GRUB_D_NOT_MEASURED: &str = "grub_d_not_measured";
/// [`UNKNOWN`]: `/etc/grub.d/40_custom` is there, and the distribution's
/// shipped form of it is not measured ([`Distro::stock_40_custom`]).
pub const GRUB_D_CUSTOM_NOT_MEASURED: &str = "grub_d_custom_not_measured";
/// [`UNKNOWN`]: GRUB's environment block is there, and the keys the
/// distribution's `grub.cfg` writes are not measured
/// ([`Distro::grubenv_keys`] is `None`).
pub const GRUBENV_NOT_MEASURED: &str = "grubenv_not_measured";
/// [`UNKNOWN`]: the efivar `LoaderInfo` is there, and the value the
/// distribution's GRUB writes is not measured
/// ([`Distro::loader_info_grub`] is `None`).
pub const LOADER_INFO_NOT_MEASURED: &str = "loader_info_not_measured";
/// [`UNKNOWN`] (gate 2): the distribution's own ESP directory
/// (`EFI/<esp_dir>`) has no `grub.cfg` where [`Distro::esp_dir_cfg_required`];
/// the directory of another distribution does not count.
pub const ESP_DISTRO_CFG_MISSING: &str = "esp_distro_cfg_missing";
/// [`UNKNOWN`] (gate 2): an `EFI/BOOT` with a GRUB image and no
/// `grub.cfg`, on a distribution where that layout was not checked on an
/// image ([`Distro::fallback_grub_measured`]).
pub const ESP_FALLBACK_GRUB_NOT_MEASURED: &str = "esp_fallback_grub_not_measured";
/// Every detail of [`ROOT_NOT_DEFAULT`].
/// `/` is the top level whenever it is the default and passes the pin
/// check, so a default other than 5 is always `id` here.
pub const ROOT_NOT_DEFAULT_DETAILS: &[&str] = &["id"];

/// Most bytes of `/proc/cmdline` (the kernel's own limit is lower on
/// x86_64).
pub const MAX_CMDLINE: usize = 4096;
/// Most bytes of `/etc/fstab`.
pub const MAX_FSTAB: usize = 64 * 1024;
/// Most bytes of each of `/etc/default/grub` and `grub.d/*.cfg`.
pub const MAX_DEFAULT_GRUB: usize = 64 * 1024;
/// Most files in `/etc/default/grub.d` read.
pub const MAX_DEFAULT_GRUB_FILES: usize = 32;
/// Most bytes of the `grub.cfg` GRUB reads.
pub const MAX_GRUB_CFG: usize = 1024 * 1024;
/// Most bytes of an ESP `grub.cfg` (three short lines).
pub const MAX_ESP_GRUB_CFG: usize = 4096;
/// The size of GRUB's environment block, exactly.
pub const GRUBENV_SIZE: usize = 1024;
/// Most bytes of `os-release`.
pub const MAX_OS_RELEASE: usize = 64 * 1024;
/// The first line of the environment block.
pub const GRUBENV_HEADER: &str = "# GRUB Environment Block\n";
/// The line `grub-editenv` of GRUB 2.12 writes right after the header
/// (seen on the stock Ubuntu 24.04 server install); accepted only there
/// and only exactly.
pub const GRUBENV_WARNING: &str =
    "# WARNING: Do not edit this file by tools other than grub-editenv!!!\n";
/// The keys accepted in the environment block on Ubuntu ([`UBUNTU`]).
pub const GRUBENV_KEYS: &[&str] = &[
    "saved_entry",
    "next_entry",
    "prev_saved_entry",
    // Written by the initrdfail logic of Ubuntu's grub.cfg (`save_env
    // prev_entry`); an entry name, like next_entry.
    "prev_entry",
    "recordfail",
    "boot_once",
    "initrdfail",
    // Written by /etc/grub.d/01_track_initrdless_boot_fallback, which
    // Ubuntu's cloud images ship: it only copies initrdfail into this
    // key with save_env, and changes no boot argument, root or entry.
    "initrdless_boot_fallback_triggered",
];
/// The machines accepted.
pub const ARCHES: &[&str] = &["x86_64", "aarch64"];
/// The top-level subvolume's ID.
pub const TOP_LEVEL_ID: u64 = 5;
/// The efivar of the Boot Loader Interface (systemd's vendor GUID).
/// systemd-boot sets it, and so does GRUB 2.12's `bli` module; its value
/// is read with [`check_loader_info`].
pub const LOADER_INFO: &str = "LoaderInfo-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";
/// Traces of another boot loader, relative to `/`; existing at all is
/// [`UNKNOWN`] `other_loader`. Those under the ESP are read by gate 2
/// only ([`OTHER_LOADER_TRACES_ESP`]).
pub const OTHER_LOADER_TRACES: &[&str] = &[
    "boot/loader/entries",
    "boot/refind_linux.conf",
    "efi/loader",
    "etc/kernel/cmdline",
    "etc/kernel/install.conf",
];
/// The same, under the ESP mounted at `/boot/efi`; also any
/// `EFI/Linux/*.efi` (a unified kernel image).
pub const OTHER_LOADER_TRACES_ESP: &[&str] = &[
    "boot/efi/loader",
    "boot/efi/EFI/refind",
    "boot/efi/EFI/systemd",
];

/// Why a check refused: [`PINNED`], [`UNKNOWN`] or [`ROOT_NOT_DEFAULT`],
/// and a detail from that code's list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Finding {
    /// The code.
    pub code: &'static str,
    /// The detail (for the journal and the audit record only).
    pub detail: &'static str,
}

impl Finding {
    /// A pin.
    pub const fn pinned(detail: &'static str) -> Finding {
        Finding {
            code: PINNED,
            detail,
        }
    }

    /// An unknown or unreadable shape.
    pub const fn unknown(detail: &'static str) -> Finding {
        Finding {
            code: UNKNOWN,
            detail,
        }
    }

    /// The mounted `/` is not the default, or the default not the top
    /// level.
    pub const fn root_not_default(detail: &'static str) -> Finding {
        Finding {
            code: ROOT_NOT_DEFAULT,
            detail,
        }
    }
}

impl From<Finding> for pezate_rollback_core::boot::BootFinding {
    fn from(f: Finding) -> pezate_rollback_core::boot::BootFinding {
        pezate_rollback_core::boot::BootFinding {
            code: f.code,
            detail: f.detail,
        }
    }
}

/// Whether a mount option list pins the subvolume (the pin rule).
pub fn options_pin(options: &str) -> bool {
    options.contains("subvol")
}

/// Text, if `bytes` is UTF-8 with no control character but newline and
/// tab.
fn text(bytes: &[u8]) -> Option<&str> {
    let s = std::str::from_utf8(bytes).ok()?;
    (!s.chars().any(|c| c.is_control() && c != '\n' && c != '\t')).then_some(s)
}

/// Split a kernel command line into `(name, value)` arguments.
/// Documentation/admin-guide/kernel-parameters.rst says arguments are
/// `param` or `param=value` and that double quotes can be used to protect
/// spaces in values (`param="spaces in here"`): whitespace outside double
/// quotes separates. The rest is pezate's own rule, narrower than the
/// documentation and refusing forms it does not understand: a quote at the
/// start of an argument or of its value is dropped, with one at its end;
/// `None` for an unclosed quote, or a quote left anywhere else.
/// A quote around a whole argument (`"rootflags=subvol=@"`) is removed the
/// same way, so that a pinned `rootflags` or a `PARTUUID` root is still
/// found: this errs towards seeing a pin, and is stricter than the
/// documented form.
fn kernel_args(line: &str) -> Option<Vec<(String, Option<String>)>> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    for c in line.chars() {
        if c == '"' {
            quoted = !quoted;
        }
        if c.is_ascii_whitespace() && !quoted {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if quoted {
        return None;
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    let mut out = Vec::new();
    for w in words {
        let mut w = w.as_str();
        let mut strip_end = false;
        if let Some(rest) = w.strip_prefix('"') {
            w = rest;
            strip_end = true;
        }
        let (name, value) = match w.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (w, None),
        };
        let value = value.map(|v| match v.strip_prefix('"') {
            Some(rest) => {
                strip_end = true;
                rest
            }
            None => v,
        });
        let (name, value) = match (strip_end, value) {
            (true, Some(v)) => (name, Some(v.strip_suffix('"').unwrap_or(v))),
            (true, None) => (name.strip_suffix('"').unwrap_or(name), None),
            (false, v) => (name, v),
        };
        if name.contains('"') || value.is_some_and(|v| v.contains('"')) {
            return None;
        }
        out.push((name.to_string(), value.map(str::to_string)));
    }
    Some(out)
}

/// `/proc/cmdline` (gate 1): booted by GRUB, no `rootflags=` pins, and
/// no `root=PARTUUID=` (unknown `force_partuuid`).
pub fn check_cmdline(bytes: &[u8]) -> Result<(), Finding> {
    let bad = Finding::unknown("cmdline_unparsable");
    if bytes.len() > MAX_CMDLINE {
        return Err(bad);
    }
    let s = text(bytes).ok_or(bad)?;
    let s = s.strip_suffix('\n').unwrap_or(s);
    if s.contains(['\n', '\t']) {
        return Err(bad);
    }
    let args = kernel_args(s).ok_or(bad)?;
    if !args
        .first()
        .is_some_and(|(n, v)| n == "BOOT_IMAGE" && v.is_some())
    {
        return Err(Finding::unknown("not_grub"));
    }
    for (name, value) in &args {
        if name == "rootflags" && options_pin(value.as_deref().unwrap_or("")) {
            return Err(Finding::pinned("cmdline"));
        }
    }
    // Booted by PARTUUID (GRUB_FORCE_PARTUUID): a pin above wins, as in
    // check_grub_cfg. Every `root=` is looked at, not only the last.
    if args
        .iter()
        .any(|(n, v)| n == "root" && v.as_deref().is_some_and(|v| v.starts_with("PARTUUID=")))
    {
        return Err(Finding::unknown("force_partuuid"));
    }
    Ok(())
}

/// Decode fstab's `\ooo` escapes; `None` for a bad one.
fn unescape_octal(field: &str) -> Option<String> {
    let b = field.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c != b'\\' {
            out.push(c);
            i += 1;
            continue;
        }
        let digits = b.get(i + 1..i + 4)?;
        let mut v: u32 = 0;
        for &d in digits {
            if !(b'0'..=b'7').contains(&d) {
                return None;
            }
            v = v * 8 + u32::from(d - b'0');
        }
        out.push(u8::try_from(v).ok()?);
        i += 4;
    }
    String::from_utf8(out).ok()
}

/// Lines that are neither empty nor comments, trimmed.
fn content_lines(s: &str) -> impl Iterator<Item = &str> {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// One content line of `/etc/fstab` ([`parse_fstab`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FstabEntry {
    /// The first field (the device), as written.
    pub spec: String,
    /// The mount point, its `\ooo` escapes decoded.
    pub point: String,
    /// The type.
    pub fstype: String,
    /// The options, as written.
    pub options: String,
}

/// Every content line of `/etc/fstab`, read as strictly as gate 1 reads
/// the line of `/`: at most [`MAX_FSTAB`] bytes of UTF-8 without control
/// characters but newline and tab (else `fstab_unreadable`), and every
/// line of 4 to 6 fields with a mount point whose escapes decode (else
/// `fstab_root`).
pub fn parse_fstab(bytes: &[u8]) -> Result<Vec<FstabEntry>, &'static str> {
    if bytes.len() > MAX_FSTAB {
        return Err("fstab_unreadable");
    }
    let s = text(bytes).ok_or("fstab_unreadable")?;
    let mut out = Vec::new();
    for line in content_lines(s) {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        if !(4..=6).contains(&fields.len()) {
            return Err("fstab_root");
        }
        out.push(FstabEntry {
            spec: fields[0].to_string(),
            point: unescape_octal(fields[1]).ok_or("fstab_root")?,
            fstype: fields[2].to_string(),
            options: fields[3].to_string(),
        });
    }
    Ok(out)
}

/// Decode fstab's `\ooo` escapes in a field other than the mount point
/// (the device of a line); `None` for a bad one.
pub fn fstab_unescape(field: &str) -> Option<String> {
    unescape_octal(field)
}

/// `/etc/fstab`: exactly one line for `/`, of type `btrfs`, whose options
/// do not pin.
pub fn check_fstab(bytes: &[u8]) -> Result<(), Finding> {
    let entries = parse_fstab(bytes).map_err(Finding::unknown)?;
    let bad = Finding::unknown("fstab_root");
    let mut root = None;
    for e in &entries {
        if e.point == "/" && root.replace(e).is_some() {
            return Err(bad);
        }
    }
    let root = root.ok_or(bad)?;
    if root.fstype != "btrfs" {
        return Err(bad);
    }
    if options_pin(&root.options) {
        return Err(Finding::pinned("fstab"));
    }
    Ok(())
}

/// `subvol` anywhere in a text file, comment lines included (a `#` line
/// may be inside a quoted value of a shell file), pins with `pinned`; a
/// file over `max`, not UTF-8 or with a control character is `unknown`.
fn text_pin(
    bytes: &[u8],
    max: usize,
    pinned: &'static str,
    unknown: &'static str,
) -> Result<(), Finding> {
    if bytes.len() > max {
        return Err(Finding::unknown(unknown));
    }
    let s = text(bytes).ok_or(Finding::unknown(unknown))?;
    if s.contains("subvol") {
        return Err(Finding::pinned(pinned));
    }
    Ok(())
}

/// The variable that makes Ubuntu's `10_linux` boot by `PARTUUID` and
/// first try without an initrd, falling back on the next boot
/// (`initrdfail`); Ubuntu's cloud images set it in
/// `/etc/default/grub.d/40-force-partuuid.cfg`. That boot path was not
/// checked against the rollback, so a configuration that names it is
/// unknown.
pub const GRUB_FORCE_PARTUUID: &str = "GRUB_FORCE_PARTUUID";

/// `/etc/default/grub` or one `/etc/default/grub.d/*.cfg`, as text: any
/// `subvol`, comments included, pins (it reaches the next `update-grub`).
/// Then any [`GRUB_FORCE_PARTUUID`] is unknown `force_partuuid`, searched
/// the same way: as text anywhere, comment lines included (a `#` line
/// may be inside a quoted value of a shell file, and an assignment can
/// be spelled many ways). A file with both pins: the pin is checked
/// first. Never run as a shell script.
pub fn check_default_grub(bytes: &[u8]) -> Result<(), Finding> {
    text_pin(
        bytes,
        MAX_DEFAULT_GRUB,
        "default_grub",
        "default_grub_unreadable",
    )?;
    // text_pin has checked the size and that it is text.
    let s = text(bytes).ok_or(Finding::unknown("default_grub_unreadable"))?;
    if s.contains(GRUB_FORCE_PARTUUID) {
        return Err(Finding::unknown("force_partuuid"));
    }
    Ok(())
}

/// The initramfs-tools configuration the initramfs's `init` reads
/// (`initramfs.conf` and every file of a `conf.d`), as text: any `subvol`,
/// comments included, pins (`ROOTFLAGS` reaches the mount of `/`).
pub fn check_initramfs_conf(bytes: &[u8]) -> Result<(), Finding> {
    text_pin(bytes, MAX_DEFAULT_GRUB, "initramfs", "initramfs_unreadable")
}

/// The files initramfs-tools reads its configuration from, relative to
/// `/`: one file, then every file of each directory.
pub const INITRAMFS_CONF: &str = "etc/initramfs-tools/initramfs.conf";
/// The `conf.d` directories of initramfs-tools.
/// Measured on Ubuntu 24.04 only: measure again when a release is added
/// to the boot gates' distribution table.
pub const INITRAMFS_CONF_DIRS: &[&str] = &[
    "etc/initramfs-tools/conf.d",
    "usr/share/initramfs-tools/conf.d",
];

/// The names a stock Ubuntu 24.04 has in `/etc/grub.d`, as seen on the
/// server and desktop installer images (desktop adds `20_memtest86+`,
/// from the memtest86+ package) and the cloud image (adds
/// `01_track_initrdless_boot_fallback`, which no package owns, so its
/// name is not enough: its content must be
/// [`TRACK_INITRDLESS_BOOT_FALLBACK`] by size and digest, see
/// [`check_01_track_initrdless_boot_fallback`]). Matched by exact name.
pub const GRUB_D_NAMES: &[&str] = &[
    "00_header",
    "01_track_initrdless_boot_fallback",
    "05_debian_theme",
    "10_linux",
    "10_linux_zfs",
    "20_linux_xen",
    "20_memtest86+",
    "25_bli",
    "30_os-prober",
    "30_uefi-firmware",
    "35_fwupd",
    "40_custom",
    "41_custom",
    "README",
];

/// The entries of `/etc/grub.d` on distribution `d`: without a measured
/// list ([`Distro::grub_d_names`] `None`) unknown [`GRUB_D_NOT_MEASURED`]
/// whatever the names (none included); otherwise any name outside that
/// list (a script of a person's, a backup) is unknown `grub_d_unknown`:
/// the next `update-grub` may run it.
pub fn check_grub_d_names<S: AsRef<str>>(d: &Distro, names: &[S]) -> Result<(), Finding> {
    let Some(known) = d.grub_d_names else {
        return Err(Finding::unknown(GRUB_D_NOT_MEASURED));
    };
    if names.iter().all(|n| known.contains(&n.as_ref())) {
        Ok(())
    } else {
        Err(Finding::unknown("grub_d_unknown"))
    }
}

/// `/etc/grub.d/40_custom` as Ubuntu ships it: `#!/bin/sh`, then
/// `exec tail -n +3 $0`, then only comments and empty lines (no entry
/// added). Anything else is unknown `grub_d_custom`. On a distribution
/// whose shipped form is not measured ([`Distro::stock_40_custom`]
/// `false`), any `40_custom` is unknown [`GRUB_D_CUSTOM_NOT_MEASURED`].
pub fn check_40_custom(d: &Distro, bytes: &[u8]) -> Result<(), Finding> {
    if !d.stock_40_custom {
        return Err(Finding::unknown(GRUB_D_CUSTOM_NOT_MEASURED));
    }
    let bad = Finding::unknown("grub_d_custom");
    if bytes.len() > MAX_DEFAULT_GRUB {
        return Err(bad);
    }
    let s = text(bytes).ok_or(bad)?;
    let mut lines = s.lines();
    if lines.next() != Some("#!/bin/sh") || lines.next() != Some("exec tail -n +3 $0") {
        return Err(bad);
    }
    if lines.any(|l| {
        let l = l.trim();
        !l.is_empty() && !l.starts_with('#')
    }) {
        return Err(bad);
    }
    Ok(())
}

/// The name of the cloud image's script in `/etc/grub.d`.
pub const TRACK_INITRDLESS_BOOT_FALLBACK_NAME: &str = "01_track_initrdless_boot_fallback";

/// What a script in `/etc/grub.d` must be, when its name alone is not
/// enough: its exact size and the SHA-256 of its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownScript {
    /// Its size in bytes.
    pub size: usize,
    /// SHA-256 of its bytes, 64 lowercase hex digits.
    pub sha256: &'static str,
}

/// `/etc/grub.d/01_track_initrdless_boot_fallback` as an Ubuntu 24.04
/// cloud image has it: a file no package owns. What it adds to
/// `grub.cfg` only copies `initrdfail` into the environment key
/// `initrdless_boot_fallback_triggered` with `save_env` (or unsets it);
/// it changes no boot argument, root or entry. Only its size and digest
/// are kept here, not its text.
pub const TRACK_INITRDLESS_BOOT_FALLBACK: KnownScript = KnownScript {
    size: 638,
    sha256: "7fa24121fb3da56e062653752d180b440e82e32cbdb2987ae6dfdd81cc266818",
};

/// The script of `/etc/grub.d` that must be [`KnownScript`] `known` to
/// pass: exactly `known.size` bytes whose SHA-256 is `known.sha256`. A
/// file of another size, or other bytes, is unknown `grub_d_unknown`, as
/// a name outside [`GRUB_D_NAMES`] is.
pub fn check_known_script(bytes: &[u8], known: &KnownScript) -> Result<(), Finding> {
    let bad = Finding::unknown("grub_d_unknown");
    if bytes.len() != known.size {
        return Err(bad);
    }
    let digest = pezate_plan_model::hash_bytes(bytes);
    if digest.strip_prefix("sha256:") != Some(known.sha256) {
        return Err(bad);
    }
    Ok(())
}

/// `/etc/grub.d/01_track_initrdless_boot_fallback`: exactly
/// [`TRACK_INITRDLESS_BOOT_FALLBACK`] ([`check_known_script`]).
pub fn check_01_track_initrdless_boot_fallback(bytes: &[u8]) -> Result<(), Finding> {
    check_known_script(bytes, &TRACK_INITRDLESS_BOOT_FALLBACK)
}

/// What the gates know of one distribution: a row of [`DISTROS`], chosen
/// by os-release's `ID` and `VERSION_ID` ([`release`]). A value not measured on
/// the distribution's images is `None` or `false`, and the check that
/// needs it refuses with a detail of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Distro {
    /// os-release's `ID`, compared exactly (case-sensitive).
    pub id: &'static str,
    /// The os-release `VERSION_ID`s accepted, each compared exactly
    /// (case-sensitive, no prefix match: `24.04.1` is not `24.04`); any
    /// other is [`RELEASE_NOT_MEASURED`].
    pub version_ids: &'static [&'static str],
    /// The ESP directory its GRUB is installed in, `EFI/<esp_dir>`
    /// (the GRUB manual's `--bootloader-id`). Compared without case on
    /// the ESP, as vfat does. The directory of any other distribution is
    /// one more directory, read like any other.
    pub esp_dir: &'static str,
    /// Whether `EFI/<esp_dir>/grub.cfg` must be there
    /// ([`ESP_DISTRO_CFG_MISSING`]).
    pub esp_dir_cfg_required: bool,
    /// Whether an `EFI/BOOT` with GRUB images but no `grub.cfg` was
    /// checked on an image to boot through `EFI/<esp_dir>/grub.cfg`;
    /// `false`: such a directory is [`ESP_FALLBACK_GRUB_NOT_MEASURED`].
    pub fallback_grub_measured: bool,
    /// The names `/etc/grub.d` may hold; `None`:
    /// [`GRUB_D_NOT_MEASURED`].
    pub grub_d_names: Option<&'static [&'static str]>,
    /// The scripts of `/etc/grub.d` that no package owns, each by name
    /// with its size and digest ([`check_known_script`]).
    pub known_grub_d_scripts: &'static [(&'static str, KnownScript)],
    /// Whether the shipped `40_custom` is known ([`check_40_custom`]);
    /// `false`: [`GRUB_D_CUSTOM_NOT_MEASURED`].
    pub stock_40_custom: bool,
    /// The keys accepted in GRUB's environment block; `None`:
    /// [`GRUBENV_NOT_MEASURED`].
    pub grubenv_keys: Option<&'static [&'static str]>,
    /// The start of the `LoaderInfo` value its GRUB writes; `None`:
    /// [`LOADER_INFO_NOT_MEASURED`].
    pub loader_info_grub: Option<&'static str>,
}

/// Ubuntu: the values measured on Ubuntu 24.04's installer and cloud
/// images; no other release is accepted.
pub const UBUNTU: Distro = Distro {
    id: "ubuntu",
    version_ids: &["24.04"],
    esp_dir: "ubuntu",
    esp_dir_cfg_required: false,
    fallback_grub_measured: true,
    grub_d_names: Some(GRUB_D_NAMES),
    known_grub_d_scripts: &[(
        TRACK_INITRDLESS_BOOT_FALLBACK_NAME,
        TRACK_INITRDLESS_BOOT_FALLBACK,
    )],
    stock_40_custom: true,
    grubenv_keys: Some(GRUBENV_KEYS),
    loader_info_grub: Some(LOADER_INFO_GRUB),
};

/// Debian: only its ESP directory (Debian's wiki on UEFI: `EFI/debian`).
/// Nothing else is measured on a Debian image yet, so each check that
/// needs a value refuses; `/etc/grub.d` always does
/// ([`GRUB_D_NOT_MEASURED`]). Its releases are the two the
/// security-update gate knows, so that Debian 12 and 13 still reach the
/// checks that name what is not measured; any other is
/// [`RELEASE_NOT_MEASURED`].
pub const DEBIAN: Distro = Distro {
    id: "debian",
    version_ids: &["12", "13"],
    esp_dir: "debian",
    esp_dir_cfg_required: true,
    fallback_grub_measured: false,
    grub_d_names: None,
    known_grub_d_scripts: &[],
    stock_40_custom: false,
    grubenv_keys: None,
    loader_info_grub: None,
};

/// Every distribution the gates know. Any other `ID` is unknown `os`; a
/// `VERSION_ID` not in the row's list is [`RELEASE_NOT_MEASURED`].
pub const DISTROS: &[Distro] = &[UBUNTU, DEBIAN];

/// The row of [`DISTROS`] whose `id` is exactly `id` (case-sensitive;
/// `ID_LIKE` is never looked at).
pub fn distro(id: &str) -> Option<&'static Distro> {
    DISTROS.iter().find(|d| d.id == id)
}

/// The row of [`DISTROS`] for an `ID` and a `VERSION_ID`: unknown `os`
/// when no row has the `ID`, [`RELEASE_NOT_MEASURED`] when the row does
/// not list the `VERSION_ID`.
pub fn release(id: &str, version_id: &str) -> Result<&'static Distro, Finding> {
    let d = distro(id).ok_or(Finding::unknown("os"))?;
    if d.version_ids.contains(&version_id) {
        Ok(d)
    } else {
        Err(Finding::unknown(RELEASE_NOT_MEASURED))
    }
}

/// The row of [`DISTROS`] for an `os-release` file, read by the
/// security-update gate's reader
/// ([`pezate_apt_index::distro_of_os_release`]: `ID`, `VERSION_ID` and
/// `VERSION_CODENAME` each exactly once, plain or in one pair of quotes,
/// naming a release that gate knows), then [`release`]. Unknown `os` for
/// anything that reader refuses or a file over [`MAX_OS_RELEASE`];
/// [`RELEASE_NOT_MEASURED`] for a release it knows that no row lists.
pub fn distro_of_os_release(bytes: &[u8]) -> Result<&'static Distro, Finding> {
    let os = Finding::unknown("os");
    if bytes.len() > MAX_OS_RELEASE {
        return Err(os);
    }
    let known = pezate_apt_index::distro_of_os_release(bytes).map_err(|_| os)?;
    release(known.id, known.version_id)
}

/// `/etc/grub.d/41_custom`, as text: any `subvol` pins (`grub_d`).
pub fn check_41_custom(bytes: &[u8]) -> Result<(), Finding> {
    text_pin(bytes, MAX_DEFAULT_GRUB, "grub_d", "grub_d_custom")
}

/// The words taken off the front of a command: the shell keywords before
/// a command (`if linux ...; then` runs `linux`).
const LEADING: &[&str] = &["then", "else", "do", "if", "elif", "while", "until", "!"];

/// The commands of one `grub.cfg` line: split at `;` and at the words
/// `{` and `}`, without the leading keywords of [`LEADING`].
fn commands(line: &str) -> Vec<Vec<&str>> {
    let mut out = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    for word in line.split_ascii_whitespace() {
        for (i, part) in word.split(';').enumerate() {
            if i > 0 {
                out.push(std::mem::take(&mut cur));
            }
            if part.is_empty() {
                continue;
            }
            if part == "{" || part == "}" {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            cur.push(part);
        }
    }
    out.push(cur);
    out.into_iter()
        .map(|c| {
            let skip = c.iter().take_while(|w| LEADING.contains(*w)).count();
            c[skip..].to_vec()
        })
        .filter(|c| !c.is_empty())
        .collect()
}

/// A value `vt_handoff` may be given: empty or `vt.handoff=<digits>`.
fn vt_handoff_ok(v: &str) -> bool {
    v.is_empty()
        || v.strip_prefix("vt.handoff=")
            .is_some_and(|d| !d.is_empty() && d.len() <= 3 && d.bytes().all(|b| b.is_ascii_digit()))
}

/// The includes `41_custom` writes; any other `source`, `configfile` or
/// `.` is unknown.
const CUSTOM_INCLUDES: &[&[&str]] = &[
    &["source", "${config_directory}/custom.cfg"],
    &["source", "$prefix/custom.cfg"],
];

/// Commands that read another file of commands or entries.
fn is_include(cmd: &str) -> bool {
    matches!(cmd, "source" | "configfile" | ".")
        || cmd.starts_with("extract_")
        || cmd.starts_with("legacy_")
        || cmd.starts_with("syslinux_")
}

/// Commands that run text as commands, or load a kernel with arguments
/// other than by `linux`.
fn is_refused_command(cmd: &str) -> bool {
    cmd == "eval"
        || cmd.starts_with("module")
        || cmd.starts_with("multiboot")
        || cmd.starts_with("xen_")
}

/// A command name: only `[A-Za-z0-9_.[]-]` (no quote, `$`, `\`, brace).
fn plain_command(cmd: &str) -> bool {
    cmd.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'[' | b']' | b'-'))
}

/// `name=value` with a plain variable name: the assignment, if `word`
/// is one.
fn assignment(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let mut b = name.bytes();
    let first = b.next()?;
    (first.is_ascii_alphabetic() || first == b'_')
        .then_some(())
        .filter(|()| b.all(|c| c.is_ascii_alphanumeric() || c == b'_'))
        .map(|()| (name, value))
}

/// The `grub.cfg` GRUB reads: every `linux`/`linuxefi` command, wherever
/// it is (menu, submenu, recovery, a condition), by the pin rule on its
/// `rootflags=`. Every command must be of a known shape: a plain command
/// name ([`plain_command`]) or an assignment; no `eval`, `module*`,
/// `multiboot*` or `xen_*`; `load_env` with no argument; `vt_handoff`
/// only in `set vt_handoff=<ok>` or `vt_handoff=<ok>`, and as
/// `$vt_handoff` or `${vt_handoff}` in a `linux` command. A `linux`
/// command with `root=PARTUUID=` (what [`GRUB_FORCE_PARTUUID`] makes
/// `10_linux` write) is unknown `force_partuuid`, after the pin. Returns
/// how many `linux` commands there are.
pub fn check_grub_cfg(bytes: &[u8]) -> Result<usize, Finding> {
    if bytes.len() > MAX_GRUB_CFG {
        return Err(Finding::unknown("grub_cfg_too_large"));
    }
    let s = text(bytes).ok_or(Finding::unknown("grub_cfg_unreadable"))?;
    let variable = Finding::unknown("grub_cfg_variable");
    let unknown_command = Finding::unknown("grub_cfg_unknown_command");
    let mut linux = 0usize;
    let mut pinned = false;
    let mut partuuid = false;
    for line in content_lines(s) {
        for cmd in commands(line) {
            let first = cmd[0];
            let mentions_vt = |words: &[&str]| words.iter().any(|w| w.contains("vt_handoff"));
            if let Some((name, value)) = assignment(first) {
                if name == "vt_handoff" {
                    if cmd.len() != 1 || !vt_handoff_ok(value) {
                        return Err(variable);
                    }
                } else if mentions_vt(&cmd) {
                    return Err(variable);
                }
                continue;
            }
            if !plain_command(first) || is_refused_command(first) {
                return Err(unknown_command);
            }
            if first == "set" {
                if let Some(v) = cmd.get(1).and_then(|w| w.strip_prefix("vt_handoff=")) {
                    if cmd.len() != 2 || !vt_handoff_ok(v) {
                        return Err(variable);
                    }
                    continue;
                }
            }
            if first == "blscfg" {
                return Err(Finding::unknown("blscfg"));
            }
            if first == "load_env" {
                if cmd.len() != 1 {
                    return Err(Finding::unknown("grub_cfg_include"));
                }
                continue;
            }
            if is_include(first) {
                if !CUSTOM_INCLUDES.contains(&cmd.as_slice()) {
                    return Err(Finding::unknown("grub_cfg_include"));
                }
                continue;
            }
            if !first.starts_with("linux") {
                if mentions_vt(&cmd) {
                    return Err(variable);
                }
                if first.starts_with("initrd") && cmd.iter().any(|w| w.contains('$')) {
                    return Err(variable);
                }
                continue;
            }
            if first != "linux" && first != "linuxefi" {
                return Err(unknown_command);
            }
            linux += 1;
            let Some(kernel) = cmd.get(1) else {
                return Err(unknown_command);
            };
            if kernel.contains('$') || kernel.contains("vt_handoff") {
                return Err(variable);
            }
            for w in &cmd[1..] {
                if w.contains(['\'', '"', '\\']) {
                    return Err(Finding::unknown("grub_cfg_quoting"));
                }
            }
            for w in &cmd[2..] {
                if w.contains('$') || w.contains("vt_handoff") {
                    if *w != "$vt_handoff" && *w != "${vt_handoff}" {
                        return Err(variable);
                    }
                    continue;
                }
                if let Some(v) = w.strip_prefix("rootflags=") {
                    pinned |= options_pin(v);
                }
                if w.starts_with("root=PARTUUID=") {
                    partuuid = true;
                }
            }
        }
    }
    if linux == 0 {
        return Err(Finding::unknown("grub_cfg_no_linux"));
    }
    if pinned {
        return Err(Finding::pinned("grub_cfg"));
    }
    // What GRUB_FORCE_PARTUUID writes (check_default_grub): also when
    // the setting was removed but update-grub was not run again.
    if partuuid {
        return Err(Finding::unknown("force_partuuid"));
    }
    Ok(linux)
}

/// What an ESP `grub.cfg` says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EspGrubCfg {
    /// The file system `search.fs_uuid` looks for.
    pub uuid: String,
    /// The path in `set prefix=($root)'<path>'`.
    pub prefix: String,
}

/// Whether `s` is a UUID as GRUB prints a btrfs one: lowercase hex,
/// 8-4-4-4-12.
pub fn is_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
}

/// An ESP `EFI/*/grub.cfg`: besides empty lines and comments, exactly
///
/// ```text
/// search.fs_uuid <uuid> root[ <hint>]
/// set prefix=($root)'<path>'
/// configfile $prefix/grub.cfg
/// ```
///
/// (spacing to be fixed from the installer images). Anything else is
/// unknown `grub_prefix`.
pub fn parse_esp_grub_cfg(bytes: &[u8]) -> Result<EspGrubCfg, Finding> {
    let bad = Finding::unknown("grub_prefix");
    if bytes.len() > MAX_ESP_GRUB_CFG {
        return Err(bad);
    }
    let s = text(bytes).ok_or(bad)?;
    let lines: Vec<&str> = content_lines(s).collect();
    let [search, prefix, configfile] = lines.as_slice() else {
        return Err(bad);
    };
    let words: Vec<&str> = search.split_ascii_whitespace().collect();
    let uuid = match words.as_slice() {
        ["search.fs_uuid", uuid, "root"] | ["search.fs_uuid", uuid, "root", _] => *uuid,
        _ => return Err(bad),
    };
    if !is_uuid(uuid) {
        return Err(bad);
    }
    let words: Vec<&str> = prefix.split_ascii_whitespace().collect();
    let path = match words.as_slice() {
        ["set", p] => p
            .strip_prefix("prefix=($root)'")
            .and_then(|p| p.strip_suffix('\''))
            .ok_or(bad)?,
        _ => return Err(bad),
    };
    if !path.starts_with('/') || path.contains(['\'', '"', '$', '\\']) {
        return Err(bad);
    }
    let words: Vec<&str> = configfile.split_ascii_whitespace().collect();
    if words != ["configfile", "$prefix/grub.cfg"] {
        return Err(bad);
    }
    Ok(EspGrubCfg {
        uuid: uuid.to_string(),
        prefix: path.to_string(),
    })
}

/// The prefix the ESP must name for `/` mounted from `root_path` (its
/// `subvol=`): that path (none for the top level) and `/boot/grub`.
pub fn expected_prefix(root_path: &str) -> String {
    let base = root_path.trim_end_matches('/');
    format!("{base}/boot/grub")
}

/// GRUB's environment block on distribution `d`: exactly
/// [`GRUBENV_SIZE`] bytes, [`GRUBENV_HEADER`], optionally
/// [`GRUBENV_WARNING`], `key=value` lines with keys from
/// [`Distro::grubenv_keys`], then `#` to the end, no key twice (which one
/// GRUB uses is not documented) and no backslash (GRUB's escape, which
/// can carry a line into a value). A value with `subvol` in it pins.
/// Without a measured key list, any block is unknown
/// [`GRUBENV_NOT_MEASURED`] (an absent block is accepted by the caller
/// without calling this).
pub fn check_grubenv(d: &Distro, bytes: &[u8]) -> Result<(), Finding> {
    let keys = d
        .grubenv_keys
        .ok_or(Finding::unknown(GRUBENV_NOT_MEASURED))?;
    let bad = Finding::unknown("grubenv");
    if bytes.len() != GRUBENV_SIZE {
        return Err(bad);
    }
    let s = std::str::from_utf8(bytes).map_err(|_| bad)?;
    let body = s.strip_prefix(GRUBENV_HEADER).ok_or(bad)?;
    let body = body.strip_prefix(GRUBENV_WARNING).unwrap_or(body);
    let mut rest = body;
    let mut pinned = false;
    let mut seen = Vec::new();
    loop {
        if rest.bytes().all(|b| b == b'#') {
            break;
        }
        let (line, after) = rest.split_once('\n').ok_or(bad)?;
        let (key, value) = line.split_once('=').ok_or(bad)?;
        if !keys.contains(&key)
            || seen.contains(&key)
            || value.chars().any(|c| c.is_control() || c == '\\')
        {
            return Err(bad);
        }
        seen.push(key);
        pinned |= value.contains("subvol");
        rest = after;
    }
    if pinned {
        return Err(Finding::pinned("grubenv"));
    }
    Ok(())
}

/// The mounts gate 2 looks at, from `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootMounts {
    /// The subvolume mounted as `/` ([`mountinfo::parse_root`]).
    pub root: RootSubvolume,
    /// The source of `/` (its device, as mountinfo prints it).
    pub root_source: String,
    /// Whether something is mounted at `/boot`.
    pub boot_mounted: bool,
    /// Whether something is mounted below `/boot` other than at
    /// `/boot/efi` (below `/boot/efi` included): GRUB would read the
    /// btrfs under it, pezate what is on top.
    pub other_boot_mount: bool,
    /// The file system types mounted at `/boot/efi`, in order.
    pub esp_types: Vec<String>,
}

/// The mounts of `/`, `/boot` and `/boot/efi` in a whole mountinfo file.
pub fn parse_boot_mounts(bytes: &[u8]) -> Result<BootMounts, Finding> {
    let bad = Finding::unknown("mountinfo");
    let root = mountinfo::parse_root(bytes).map_err(|_| bad)?;
    let body = bytes.strip_suffix(b"\n").ok_or(bad)?;
    let mut root_source: Option<Vec<u8>> = None;
    let mut boot_mounted = false;
    let mut other_boot_mount = false;
    let mut esp_types = Vec::new();
    for raw in body.split(|&b| b == b'\n') {
        let point = mountinfo::mount_point(raw).map_err(|_| bad)?;
        match point.as_slice() {
            b"/" | b"/boot" | b"/boot/efi" => {}
            p if p.starts_with(b"/boot/") => {
                other_boot_mount = true;
                continue;
            }
            _ => continue,
        }
        let line = mountinfo::parse_line(raw).map_err(|_| bad)?;
        match point.as_slice() {
            b"/" => {
                if root_source
                    .replace(line.source.clone())
                    .is_some_and(|s| s != line.source)
                {
                    return Err(bad);
                }
            }
            b"/boot" => boot_mounted = true,
            _ => esp_types.push(String::from_utf8(line.fstype.to_vec()).map_err(|_| bad)?),
        }
    }
    let root_source = String::from_utf8(root_source.ok_or(bad)?).map_err(|_| bad)?;
    Ok(BootMounts {
        root,
        root_source,
        boot_mounted,
        other_boot_mount,
        esp_types,
    })
}

/// The mounted `/` against the default subvolume's ID (gate 2): it must
/// be the default, and the top level. `/` not the top level, even when it
/// is the default, pins at the next `update-grub`.
pub fn check_subvolumes(root: &RootSubvolume, default_id: u64) -> Result<(), Finding> {
    if root.id() != default_id {
        return Err(Finding::root_not_default("id"));
    }
    // With `/` the default, `/` the top level means the default is 5.
    if root.id() != TOP_LEVEL_ID || root.path() != "/" {
        return Err(Finding::pinned(
            pezate_rollback_core::boot::NEXT_UPDATE_PINS,
        ));
    }
    Ok(())
}

/// The device name of a mount source, as `/sys/fs/btrfs/<uuid>/devices/`
/// lists it: `/dev/<name>` gives `<name>`; `/dev/mapper/<name>` is a
/// device-mapper name, to be matched with `/sys/block/dm-*/dm/name`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceDevice {
    /// A block device by its kernel name.
    Block(String),
    /// A device-mapper device by its mapper name.
    Mapper(String),
}

/// The start of the `LoaderInfo` value GRUB writes (its `bli` module,
/// GRUB 2.12 and later). Confirmed on an Ubuntu 24.04 test VM, whose
/// value was `GRUB 2.12-1ubuntu7.3`.
pub const LOADER_INFO_GRUB: &str = "GRUB ";
/// The start of the value systemd-boot writes (`systemd-boot <version>`).
/// Inferred, not yet seen on a VM.
pub const LOADER_INFO_SYSTEMD_BOOT: &str = "systemd-boot ";
/// Most bytes of the `LoaderInfo` value (after the attribute header):
/// [`MAX_LOADER_INFO_CHARS`] UTF-16 units and the final NUL.
pub const MAX_LOADER_INFO_VALUE: usize = 256;
/// Most characters of the `LoaderInfo` value, without its final NUL.
pub const MAX_LOADER_INFO_CHARS: usize = 127;

/// The raw bytes of the efivar `LoaderInfo` as efivarfs gives them: a
/// 4-byte attribute header (ignored, `NON_VOLATILE` included), then the
/// value in UTF-16LE, ending in a NUL. It names the loader of the current
/// boot, not of the next one, so it only ever refuses; GRUB is confirmed
/// by the other checks. The prefix is looked at only when the value has
/// an even length, is valid UTF-16LE ending in a NUL, and without that
/// NUL is 1 to [`MAX_LOADER_INFO_CHARS`] characters with no control
/// character. Then `Ok` for a value starting with [`LOADER_INFO_GRUB`]
/// (case-sensitive), [`UNKNOWN`] `systemd_boot` for
/// [`LOADER_INFO_SYSTEMD_BOOT`], and [`UNKNOWN`] `efivars_unreadable` for
/// anything else, as for a value that fails the shape. The value itself is
/// never returned, so it cannot reach a log. An absent `LoaderInfo` (an
/// older GRUB) is accepted by the caller without calling this. The GRUB
/// prefix is the distribution's ([`Distro::loader_info_grub`]); without a
/// measured one, a value of the right shape that is not systemd-boot's is
/// unknown [`LOADER_INFO_NOT_MEASURED`].
pub fn check_loader_info(d: &Distro, bytes: &[u8]) -> Result<(), Finding> {
    let bad = Finding::unknown("efivars_unreadable");
    let value = bytes.get(4..).ok_or(bad)?;
    if value.is_empty() || value.len() > MAX_LOADER_INFO_VALUE || value.len() % 2 != 0 {
        return Err(bad);
    }
    let units: Vec<u16> = value
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let (last, units) = units.split_last().ok_or(bad)?;
    if *last != 0 {
        return Err(bad);
    }
    let s = String::from_utf16(units).map_err(|_| bad)?;
    let chars = s.chars().count();
    if !(1..=MAX_LOADER_INFO_CHARS).contains(&chars) || s.chars().any(char::is_control) {
        return Err(bad);
    }
    if s.starts_with(LOADER_INFO_SYSTEMD_BOOT) {
        return Err(Finding::unknown("systemd_boot"));
    }
    match d.loader_info_grub {
        None => Err(Finding::unknown(LOADER_INFO_NOT_MEASURED)),
        Some(grub) if s.starts_with(grub) => Ok(()),
        Some(_) => Err(bad),
    }
}

/// The device of a mount source, if it is one of the two plain forms.
pub fn source_device(source: &str) -> Option<SourceDevice> {
    let plain = |n: &str| !n.is_empty() && !n.contains('/') && n != "." && n != "..";
    if let Some(n) = source.strip_prefix("/dev/mapper/") {
        return plain(n).then(|| SourceDevice::Mapper(n.to_string()));
    }
    let n = source.strip_prefix("/dev/")?;
    plain(n).then(|| SourceDevice::Block(n.to_string()))
}

#[cfg(test)]
#[path = "bootcfg_tests.rs"]
pub(crate) mod tests;

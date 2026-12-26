// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use super::*;
use crate::bootcfg::{PINNED, UNKNOWN};

const UUID: &str = "0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f";
const TOP: &str = "29 1 0:26 / / rw,relatime shared:1 - btrfs /dev/vda2 rw,relatime,ssd,space_cache=v2,subvolid=5,subvol=/\n";
/// `ProtectSystem=strict` stacks a read-only `/` on the same subvolume.
const TOP_RO: &str = "61 29 0:26 / / ro,relatime shared:1 - btrfs /dev/vda2 rw,relatime,ssd,space_cache=v2,subvolid=5,subvol=/\n";
const H09_ROOT: &str = "29 1 0:26 /@ / rw,relatime shared:1 - btrfs /dev/vda2 rw,relatime,ssd,space_cache=v2,subvolid=256,subvol=/@\n";
const ESP: &str =
    "40 29 252:1 / /boot/efi rw,relatime shared:30 - vfat /dev/vda1 rw,fmask=0077,dmask=0077\n";
const BOOT: &str = "41 29 252:3 / /boot rw,relatime shared:31 - ext4 /dev/vda3 rw\n";
const BOOT_GRUB: &str = "42 29 0:40 / /boot/grub rw - tmpfs tmpfs rw\n";
const PROC: &str = "23 29 0:21 / /proc rw,nosuid shared:12 - proc proc rw\n";
const CMDLINE: &str =
    "BOOT_IMAGE=/boot/vmlinuz-6.8.0-31-generic root=UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f ro quiet splash vt.handoff=7\n";
/// A stand-in for `/etc/grub.d/40_custom` with no entries: the two
/// lines the check reads, then only a comment line.
const CUSTOM_40: &str = "#!/bin/sh\nexec tail -n +3 $0\n# Hand-written test stand-in: comment lines only, no entries.\n";

fn loader_info(value: &str) -> Vec<u8> {
    let mut v = vec![0x06, 0, 0, 0];
    for u in value.encode_utf16().chain([0]) {
        v.extend_from_slice(&u.to_le_bytes());
    }
    v
}

fn grubenv(lines: &str) -> Vec<u8> {
    let mut v = format!("# GRUB Environment Block\n{lines}").into_bytes();
    v.resize(1024, b'#');
    v
}

pub(crate) struct Tree {
    pub(crate) root: PathBuf,
}

impl Drop for Tree {
    fn drop(&mut self) {
        // Give back the access taken away in a test, so it can be removed.
        for d in ["boot/efi", "boot/grub"] {
            let _ =
                std::fs::set_permissions(self.root.join(d), std::fs::Permissions::from_mode(0o755));
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Tree {
    fn put(&self, rel: &str, bytes: impl AsRef<[u8]>) {
        let p = self.root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    fn rm(&self, rel: &str) {
        let p = self.root.join(rel);
        if p.is_dir() {
            std::fs::remove_dir_all(p).unwrap();
        } else {
            std::fs::remove_file(p).unwrap();
        }
    }

    fn mkdir(&self, rel: &str) {
        std::fs::create_dir_all(self.root.join(rel)).unwrap();
    }

    fn mounts(&self, text: &str) {
        self.put("proc/self/mountinfo", text);
    }

    fn check(&self) -> Result<(), (&'static str, &'static str)> {
        let owner = std::fs::metadata("/proc/self").unwrap().uid();
        gate1(&self.root, owner).map_err(|f| (f.code, f.detail))
    }
}

/// The one accepted shape (form A) as the executor sees it, with files
/// owned by the test's user.
pub(crate) fn form_a(tag: &str) -> Tree {
    let root = std::env::temp_dir().join(format!("pezate-gate1-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let t = Tree { root };
    t.mounts(&format!("{PROC}{TOP}{TOP_RO}{ESP}"));
    t.put("proc/cmdline", CMDLINE);
    t.put(
        "usr/lib/os-release",
        "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n",
    );
    t.mkdir("etc");
    std::os::unix::fs::symlink("../usr/lib/os-release", t.root.join("etc/os-release")).unwrap();
    t.put(
        "sys/firmware/efi/efivars/BootCurrent-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        [6, 0, 0, 0, 1, 0],
    );
    t.put(
        &format!("sys/firmware/efi/efivars/{}", bootcfg::LOADER_INFO),
        loader_info("GRUB 2.12-1ubuntu7.3"),
    );
    t.put("boot/grub/grub.cfg", "linux /vmlinuz rootflags=subvol=@\n");
    t.put("boot/grub/grubenv", grubenv("recordfail=1\n"));
    t.put("boot/efi/EFI/ubuntu/grub.cfg", "anything\n");
    t.put(
        "etc/fstab",
        format!("UUID={UUID} / btrfs defaults 0 1\nUUID=ABCD-1234 /boot/efi vfat umask=0077 0 1\n"),
    );
    t.put(
        "etc/default/grub",
        "GRUB_DEFAULT=0\nGRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\nGRUB_CMDLINE_LINUX=\"\"\n",
    );
    t.put(
        "etc/default/grub.d/50-cloudimg-settings.cfg",
        "GRUB_TIMEOUT=0\n",
    );
    for name in ["00_header", "10_linux", "30_os-prober", "README"] {
        t.put(&format!("etc/grub.d/{name}"), "#!/bin/sh\nrootsubvol=x\n");
    }
    t.put("etc/grub.d/40_custom", CUSTOM_40);
    t.put(
        "etc/initramfs-tools/initramfs.conf",
        "MODULES=most\nBUSYBOX=auto\nCOMPRESS=zstd\n",
    );
    t
}

#[test]
fn form_a_passes_without_reading_grub_cfg_or_the_esp() {
    let t = form_a("ok");
    // The test fixture's grub.cfg pins: it is never read.
    assert_eq!(t.check(), Ok(()));
    // Neither can be read at all (0600 root, umask=0077): still passes.
    std::fs::set_permissions(
        t.root.join("boot/grub/grub.cfg"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    std::fs::set_permissions(
        t.root.join("boot/efi"),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    assert_eq!(t.check(), Ok(()));
    // Without LoaderInfo (an older GRUB), grubenv, default/grub(.d) and
    // grub.d.
    t.rm(&format!(
        "sys/firmware/efi/efivars/{}",
        bootcfg::LOADER_INFO
    ));
    t.rm("boot/grub/grubenv");
    t.rm("etc/default/grub");
    t.rm("etc/default/grub.d");
    t.rm("etc/grub.d");
    assert_eq!(t.check(), Ok(()));
}

#[test]
fn each_source_refuses() {
    type Tweak = fn(&Tree);
    let cases: Vec<(Tweak, (&str, &str))> = vec![
        (
            |t| t.mounts(&format!("{PROC}{H09_ROOT}{ESP}")),
            (PINNED, "next_update_pins"),
        ),
        (
            |t| t.mounts(&format!("{PROC}{TOP}{BOOT}{ESP}")),
            (UNKNOWN, "separate_boot"),
        ),
        (
            |t| t.mounts(&format!("{PROC}{TOP}{ESP}{BOOT_GRUB}")),
            (UNKNOWN, "boot_mount"),
        ),
        (|t| t.rm("proc/self/mountinfo"), (UNKNOWN, "mountinfo")),
        (
            |t| t.put("usr/lib/os-release", "ID=Debian\nID_LIKE=ubuntu\n"),
            (UNKNOWN, "os"),
        ),
        (|t| t.rm("sys/firmware/efi"), (UNKNOWN, "bios")),
        (
            |t| t.rm("sys/firmware/efi/efivars"),
            (UNKNOWN, "efivars_unreadable"),
        ),
        (
            |t| {
                t.put(
                    &format!("sys/firmware/efi/efivars/{}", bootcfg::LOADER_INFO),
                    loader_info("systemd-boot 255"),
                )
            },
            (UNKNOWN, "systemd_boot"),
        ),
        (
            |t| t.mkdir("boot/loader/entries"),
            (UNKNOWN, "other_loader"),
        ),
        (
            |t| t.put("etc/kernel/cmdline", "x"),
            (UNKNOWN, "other_loader"),
        ),
        (
            |t| t.put("proc/cmdline", "root=/dev/vda2 ro\n"),
            (UNKNOWN, "not_grub"),
        ),
        (
            |t| {
                t.put(
                    "proc/cmdline",
                    "BOOT_IMAGE=/boot/vmlinuz ro rootflags=subvol=@\n",
                )
            },
            (PINNED, "cmdline"),
        ),
        (
            |t| {
                t.put(
                    "proc/cmdline",
                    "BOOT_IMAGE=/boot/vmlinuz rootflags=\"compress=zstd, subvolid=5\"\n",
                )
            },
            (PINNED, "cmdline"),
        ),
        (
            |t| t.put("proc/cmdline", "BOOT_IMAGE=/boot/vmlinuz x=\"open\n"),
            (UNKNOWN, "cmdline_unparsable"),
        ),
        (|t| t.rm("proc/cmdline"), (UNKNOWN, "cmdline_unparsable")),
        (
            |t| t.put("boot/grub/grubenv", grubenv("kernelopts=x\n")),
            (UNKNOWN, "grubenv"),
        ),
        (
            |t| t.put("boot/grub/grubenv", grubenv("saved_entry=subvol\n")),
            (PINNED, "grubenv"),
        ),
        (
            |t| t.put("boot/grub/custom.cfg", "x"),
            (UNKNOWN, "custom_cfg"),
        ),
        (
            |t| {
                t.put(
                    "etc/fstab",
                    format!("UUID={UUID} / btrfs defaults,subvol=@ 0 1\n"),
                )
            },
            (PINNED, "fstab"),
        ),
        (
            |t| t.put("etc/fstab", format!("UUID={UUID} / ext4 defaults 0 1\n")),
            (UNKNOWN, "fstab_root"),
        ),
        (|t| t.rm("etc/fstab"), (UNKNOWN, "fstab_unreadable")),
        (
            |t| {
                t.put(
                    "etc/default/grub",
                    "GRUB_CMDLINE_LINUX=\"rootflags=subvol=@\"\n",
                )
            },
            (PINNED, "default_grub"),
        ),
        (
            |t| {
                t.put(
                    "etc/default/grub.d/99-x.cfg",
                    "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT rootflags=subvolid=5\"\n",
                )
            },
            (PINNED, "default_grub"),
        ),
        (
            |t| t.put("etc/grub.d/09_mine", "#!/bin/sh\n"),
            (UNKNOWN, "grub_d_unknown"),
        ),
        (
            |t| {
                t.put(
                    "etc/initramfs-tools/conf.d/root",
                    "ROOTFLAGS=\"-o subvolid=5\"\n",
                )
            },
            (PINNED, "initramfs"),
        ),
    ];
    for (i, (tweak, want)) in cases.into_iter().enumerate() {
        let t = form_a(&format!("case{i}"));
        tweak(&t);
        assert_eq!(t.check(), Err(want), "case {i}");
        let (code, detail) = want;
        let list = if code == PINNED {
            pezate_exec::boot::PINNED_DETAILS
        } else {
            pezate_exec::boot::UNKNOWN_DETAILS
        };
        assert!(list.contains(&detail), "case {i}: {detail}");
    }
}

#[test]
fn a_linked_or_open_file_refuses() {
    let t = form_a("link");
    t.rm("etc/fstab");
    std::os::unix::fs::symlink("../usr/lib/os-release", t.root.join("etc/fstab")).unwrap();
    assert_eq!(t.check(), Err((UNKNOWN, "fstab_unreadable")));
    let t = form_a("open");
    std::fs::set_permissions(
        t.root.join("boot/grub/grubenv"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert_eq!(t.check(), Err((UNKNOWN, "grubenv")));
}

#[test]
fn the_codes_are_the_executor_s() {
    assert_eq!(
        PINNED,
        pezate_exec::boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED
    );
    assert_eq!(UNKNOWN, pezate_exec::boot::ROLLBACK_BOOT_CONFIG_UNKNOWN);
    // Every gate-1 detail is one gate 2 knows too.
    for d in pezate_exec::boot::PINNED_DETAILS {
        assert!(bootcfg::PINNED_DETAILS.contains(d), "{d}");
    }
    for d in pezate_exec::boot::UNKNOWN_DETAILS {
        assert!(
            bootcfg::UNKNOWN_DETAILS.contains(d) || *d == pezate_exec::boot::NOT_CHECKED,
            "{d}"
        );
    }
    let f: pezate_exec::BootFinding = Finding::pinned("cmdline").into();
    assert_eq!((f.code, f.detail), (PINNED, "cmdline"));
}

fn kernel_tree(tag: &str, release: &[u8]) -> Tree {
    let root = std::env::temp_dir().join(format!("pezate-kernel-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let t = Tree { root };
    t.put("proc/sys/kernel/osrelease", release);
    t
}

#[test]
fn dpkg_lists_tell_the_modules_first() {
    let rel = "6.8.0-49-generic";
    for list in ["linux-modules", "linux-image"] {
        let t = kernel_tree(list, rel.as_bytes());
        t.put(&format!("var/lib/dpkg/info/{list}-{rel}.list"), "/.\n");
        assert!(running_kernel(&t.root).unwrap().modules, "{list}");
    }
    // Another kernel's list only, and no modules directory.
    let t = kernel_tree("other-list", rel.as_bytes());
    t.put(
        "var/lib/dpkg/info/linux-modules-6.8.0-31-generic.list",
        "/.\n",
    );
    assert!(!running_kernel(&t.root).unwrap().modules);
    // A directory of that name is not a list.
    t.mkdir(&format!("var/lib/dpkg/info/linux-image-{rel}.list"));
    assert!(!running_kernel(&t.root).unwrap().modules);
}

/// Hidden is not missing: a path that cannot be looked at (the
/// executor's sandbox, `EACCES`) gives an error, which the executor takes
/// as unverified, never `rollback_kernel_mismatch`.
#[test]
fn unreadable_is_not_missing() {
    let rel = "6.8.0-49-generic";
    let t = kernel_tree("eacces", rel.as_bytes());
    t.mkdir("var/lib/dpkg/info");
    t.mkdir("usr/lib/modules");
    let locked = t.root.join("usr/lib/modules");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    // As root, mode 000 does not stop a look: nothing to test then.
    let denied = std::fs::metadata(locked.join(rel))
        .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
    let got = running_kernel(&t.root);
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
    if denied {
        assert_eq!(got.unwrap_err().code, "kernel_modules_unreadable");
        // dpkg's list decides before the hidden directory is needed.
        t.put(&format!("var/lib/dpkg/info/linux-image-{rel}.list"), "/.\n");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let got = running_kernel(&t.root);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(got.unwrap().modules);
    }
    // ENOTDIR (a file where a directory is expected) is missing.
    let t = kernel_tree("enotdir", rel.as_bytes());
    t.put("usr/lib/modules", "x");
    t.put("var/lib/dpkg/info", "x");
    assert!(!running_kernel(&t.root).unwrap().modules);
}

#[test]
fn the_running_kernel_and_its_modules() {
    let rel = "6.8.0-49-generic";
    // usrmerge: /lib is a link to usr/lib.
    let t = kernel_tree("merged", format!("{rel}\n").as_bytes());
    t.mkdir(&format!("usr/lib/modules/{rel}"));
    std::os::unix::fs::symlink("usr/lib", t.root.join("lib")).unwrap();
    let k = running_kernel(&t.root).unwrap();
    assert_eq!((k.release.as_str(), k.modules), (rel, true));
    // Only under /lib (an unmerged tree).
    let t = kernel_tree("lib", rel.as_bytes());
    t.mkdir(&format!("lib/modules/{rel}"));
    assert!(running_kernel(&t.root).unwrap().modules);
    // Another kernel's modules only.
    let t = kernel_tree("other", format!("{rel}\n").as_bytes());
    t.mkdir("usr/lib/modules/6.8.0-31-generic");
    let k = running_kernel(&t.root).unwrap();
    assert_eq!((k.release.as_str(), k.modules), (rel, false));
    // A file of that name is not the modules.
    t.put(&format!("usr/lib/modules/{rel}"), "x");
    assert!(!running_kernel(&t.root).unwrap().modules);
    // Not a plain release: never used as a path.
    for bad in [
        &b"../../etc\n"[..],
        b"6.8/x\n",
        b"..\n",
        b"\n",
        b"6.8.0\n\n",
        b"6.8.0 x\n",
        b"\xff\n",
    ] {
        let t = kernel_tree("bad", bad);
        t.mkdir("usr/lib/modules/x");
        assert_eq!(
            running_kernel(&t.root).unwrap_err().code,
            "osrelease_unparsable",
            "{bad:?}"
        );
    }
    let long = format!("{}\n", "a".repeat(pezate_exec::boot::MAX_RELEASE + 1));
    let t = kernel_tree("long", long.as_bytes());
    assert!(running_kernel(&t.root).is_err());
    let t = kernel_tree("gone", b"x");
    t.rm("proc/sys/kernel/osrelease");
    assert_eq!(
        running_kernel(&t.root).unwrap_err().code,
        "osrelease_unreadable"
    );
}

/// A stand-in for `/etc/grub.d/41_custom` (its contents were not
/// captured): a hand-written script with no `subvol`, which is all the
/// check reads.
const STOCK_41: &str = "#!/bin/sh\n# Hand-written test stand-in.\ncat <<EOF\nsource \\${config_directory}/custom.cfg\nEOF\n";

/// A fake root of a stock Ubuntu 24.04 install made by the installer
/// image `img`: its captured files, and what was not captured (see the
/// fixtures' README.txt) as hand-written stand-ins.
fn installer(tag: &str, img: &crate::bootcfg_images::Installer) -> Tree {
    let root = std::env::temp_dir().join(format!(
        "pezate-gate1-ub24-{}-{tag}-{}",
        img.name,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let t = Tree { root };
    t.put("proc/self/mountinfo", img.mountinfo);
    t.put("proc/cmdline", img.cmdline);
    t.put(
        "usr/lib/os-release",
        "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n",
    );
    t.mkdir("etc");
    std::os::unix::fs::symlink("../usr/lib/os-release", t.root.join("etc/os-release")).unwrap();
    t.put(
        "sys/firmware/efi/efivars/BootCurrent-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        [6, 0, 0, 0, 1, 0],
    );
    t.put(
        &format!("sys/firmware/efi/efivars/{}", bootcfg::LOADER_INFO),
        loader_info("GRUB 2.12-1ubuntu7.3"),
    );
    t.put("boot/grub/grub.cfg", img.grub_cfg);
    // The ESP as found (never read by gate 1): stand-ins for the images.
    for f in img.esp_files.lines() {
        if f == "EFI/ubuntu/grub.cfg" {
            t.put(&format!("boot/efi/{f}"), img.esp_grub_cfg);
        } else {
            t.put(&format!("boot/efi/{f}"), "x");
        }
    }
    t.put("etc/fstab", img.fstab);
    t.put("etc/default/grub", img.default_grub);
    t.mkdir("etc/default/grub.d");
    for name in img.grub_d.lines() {
        let body = match name {
            "40_custom" => CUSTOM_40,
            "41_custom" => STOCK_41,
            _ => "#!/bin/sh\n",
        };
        t.put(&format!("etc/grub.d/{name}"), body);
    }
    t.put(
        "etc/initramfs-tools/initramfs.conf",
        "MODULES=most\nBUSYBOX=auto\nKEYMAP=n\nCOMPRESS=zstd\nDEVICE=\nNFSROOT=auto\nRUNSIZE=10%\nFSTYPE=auto\n",
    );
    t.mkdir("etc/initramfs-tools/conf.d");
    t
}

#[test]
fn ub24_installer_images_pass_gate1() {
    for img in crate::bootcfg_images::UB24_INSTALLERS {
        let t = installer("ok", img);
        assert_eq!(t.check(), Ok(()), "{}", img.name);
    }
}

#[test]
fn ub24_installer_images_still_refuse_a_pin() {
    let img = &crate::bootcfg_images::UB24_DESKTOP;
    let fstab = std::str::from_utf8(img.fstab).unwrap();
    let cases: Vec<(&str, String, (&str, &str))> = vec![
        (
            "proc/cmdline",
            std::str::from_utf8(img.cmdline)
                .unwrap()
                .replace(" ro ", " ro rootflags=subvol=@ "),
            (PINNED, "cmdline"),
        ),
        (
            "etc/fstab",
            fstab.replace(" btrfs defaults ", " btrfs defaults,subvol=@ "),
            (PINNED, "fstab"),
        ),
        (
            "etc/default/grub",
            std::str::from_utf8(img.default_grub).unwrap().replace(
                "GRUB_CMDLINE_LINUX=\"\"",
                "GRUB_CMDLINE_LINUX=\"rootflags=subvol=@\"",
            ),
            (PINNED, "default_grub"),
        ),
        (
            "etc/grub.d/20_memtest86+.dpkg-old",
            "#!/bin/sh\n".to_string(),
            (UNKNOWN, "grub_d_unknown"),
        ),
    ];
    for (rel, body, want) in cases {
        let t = installer("pin", img);
        t.put(rel, &body);
        assert_eq!(t.check(), Err(want), "{rel}");
    }
    // `/` mounted from `@` instead of the top level.
    let t = installer("at", img);
    let mi = std::str::from_utf8(img.mountinfo).unwrap().replace(
        "0:26 / / rw,relatime shared:1 - btrfs /dev/vda2 rw,discard=async,space_cache=v2,subvolid=5,subvol=/",
        "0:26 /@ / rw,relatime shared:1 - btrfs /dev/vda2 rw,discard=async,space_cache=v2,subvolid=256,subvol=/@",
    );
    assert_ne!(mi.as_bytes(), img.mountinfo);
    t.mounts(&mi);
    assert_eq!(t.check(), Err((PINNED, "next_update_pins")));
}

#[test]
fn the_cloud_image_track_script_is_checked_by_gate1() {
    let img = &crate::bootcfg_images::UB24_SERVER;
    let track = format!(
        "etc/grub.d/{}",
        bootcfg::TRACK_INITRDLESS_BOOT_FALLBACK_NAME
    );
    // Without the script: accepted (the installer images).
    let t = installer("track-none", img);
    assert_eq!(t.check(), Ok(()));
    // Any content gate 1 reads is held to the production constants; the
    // real script's text is not in this repository, so only refusals are
    // shown on a tree (a match is shown on bytes, in bootcfg's tests).
    let (body, _) = crate::bootcfg_images::synthetic_script();
    for content in [body.clone(), vec![b'#'; 638], Vec::new()] {
        let t = installer("track-bad", img);
        t.put(&track, &content);
        assert_eq!(t.check(), Err((UNKNOWN, "grub_d_unknown")), "{content:?}");
    }
    // The cloud image's grubenv, with the key the script writes.
    assert_eq!(
        bootcfg::check_grubenv(&bootcfg::UBUNTU, crate::bootcfg_images::CLOUD_GRUBENV),
        Ok(())
    );
}

#[test]
fn a_force_partuuid_cfg_is_refused_by_gate1() {
    let img = &crate::bootcfg_images::UB24_SERVER;
    // The cloud image's /etc/default/grub, without the cfg: accepted.
    let t = installer("partuuid-ok", img);
    t.put(
        "etc/default/grub",
        crate::bootcfg_images::CLOUD_DEFAULT_GRUB,
    );
    assert_eq!(t.check(), Ok(()));
    // With the image's 40-force-partuuid.cfg: refused.
    t.put(
        "etc/default/grub.d/40-force-partuuid.cfg",
        "# Force boot by PARTUUID\nGRUB_FORCE_PARTUUID=00000000-0000-0000-0000-000000000000\n",
    );
    assert_eq!(t.check(), Err((UNKNOWN, "force_partuuid")));
    // A file that is not a .cfg is not read by update-grub, nor here.
    let t = installer("partuuid-other", img);
    t.put(
        "etc/default/grub.d/40-force-partuuid.cfg.disabled",
        "GRUB_FORCE_PARTUUID=x\n",
    );
    assert_eq!(t.check(), Ok(()));
}

/// The running kernel booted by PARTUUID (the setting removed, but not
/// rebooted since): refused by its /proc/cmdline alone; root=UUID= as the
/// images boot passes.
#[test]
fn a_cmdline_booted_by_partuuid_is_refused_by_gate1() {
    for img in crate::bootcfg_images::UB24_INSTALLERS {
        let cmdline = std::str::from_utf8(img.cmdline).unwrap();
        assert!(cmdline.contains(" root=UUID="), "{}", img.name);
        let t = installer("cmdline-uuid", img);
        assert_eq!(t.check(), Ok(()), "{}", img.name);
        let t = installer("cmdline-partuuid", img);
        let start = cmdline.find("root=UUID=").unwrap();
        let end = start + cmdline[start..].find(' ').unwrap();
        let partuuid = format!(
            "{}root=PARTUUID=00000000-0000-0000-0000-000000000000{}",
            &cmdline[..start],
            &cmdline[end..]
        );
        t.put("proc/cmdline", &partuuid);
        assert_eq!(t.check(), Err((UNKNOWN, "force_partuuid")), "{}", img.name);
    }
}

/// Gate 1 and gate 2 both list the detail of `GRUB_FORCE_PARTUUID`.
#[test]
fn force_partuuid_is_a_detail_of_both_gates() {
    assert!(bootcfg::UNKNOWN_DETAILS.contains(&"force_partuuid"));
    assert!(pezate_exec::boot::UNKNOWN_DETAILS.contains(&"force_partuuid"));
}

/// A host that has dracut is refused before the plan is applied (its
/// configuration is not read for a pin yet): each trace, and the file
/// list of each dracut package. Other lists change nothing.
#[test]
fn a_dracut_host_is_refused_before_the_apply() {
    let t = form_a("dracut-none");
    t.put("var/lib/dpkg/info/initramfs-tools.list", "");
    t.put("var/lib/dpkg/info/dracutx.list", "");
    t.put("var/lib/dpkg/info/dracut.md5sums", "");
    // As on a stock Ubuntu 24.04: dracut-install alone is not dracut.
    t.put("var/lib/dpkg/info/dracut-install.list", "");
    t.put("usr/lib/dracut/dracut.conf.d/50-snapd.conf", "x\n");
    t.mkdir("usr/lib/dracut/modules.d");
    t.mkdir("etc/dracut.conf.d");
    assert_eq!(t.check(), Ok(()));
    drop(t);
    type Tweak = fn(&Tree);
    let traces: [(&str, Tweak); 4] = [
        ("conf", |t| t.put("etc/dracut.conf", "")),
        ("confd", |t| t.put("etc/dracut.conf.d/10-x.conf", "")),
        ("prog", |t| t.put("usr/bin/dracut", "")),
        ("local", |t| t.put("usr/local/sbin/dracut", "")),
    ];
    for (tag, tweak) in traces {
        let t = form_a(&format!("dracut-{tag}"));
        tweak(&t);
        assert_eq!(t.check(), Err((UNKNOWN, "dracut")), "{tag}");
    }
    for (i, pkg) in ["dracut", "dracut:amd64", "dracut-core", "dracut-network"]
        .iter()
        .enumerate()
    {
        let t = form_a(&format!("dracut-pkg{i}"));
        t.put(&format!("var/lib/dpkg/info/{pkg}.list"), "/.\n");
        assert_eq!(t.check(), Err((UNKNOWN, "dracut")), "{pkg}");
    }
}

/// A Debian host passes the `ID` (exact, case-sensitive; `ID_LIKE` is
/// not used) and is then refused by name for each value of its row not
/// measured yet: `LoaderInfo`, the environment block, `/etc/grub.d`
/// (also when it is missing or empty) and `40_custom`. Ubuntu's own
/// values (the cloud image's tracking script) are never used for it.
#[test]
fn debian_is_refused_by_name_until_measured() {
    let t = form_a("debian");
    for id in [
        "ID=Debian\n",
        "ID=DEBIAN\n",
        "ID=debian-like\n",
        "ID_LIKE=debian\n",
    ] {
        t.put("usr/lib/os-release", id);
        assert_eq!(t.check(), Err((UNKNOWN, "os")), "{id}");
    }
    t.put(
        "usr/lib/os-release",
        "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\nID=debian\n",
    );
    assert_eq!(t.check(), Err((UNKNOWN, bootcfg::LOADER_INFO_NOT_MEASURED)));
    // systemd-boot is still told apart.
    let li = format!("sys/firmware/efi/efivars/{}", bootcfg::LOADER_INFO);
    t.put(&li, loader_info("systemd-boot 252"));
    assert_eq!(t.check(), Err((UNKNOWN, "systemd_boot")));
    t.rm(&li);
    assert_eq!(t.check(), Err((UNKNOWN, bootcfg::GRUBENV_NOT_MEASURED)));
    t.rm("boot/grub/grubenv");
    assert_eq!(t.check(), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
    // Only stock names, none, or no directory at all: never an empty
    // list that passes.
    for name in [
        "00_header",
        "10_linux",
        "30_os-prober",
        "README",
        "40_custom",
    ] {
        t.rm(&format!("etc/grub.d/{name}"));
    }
    assert_eq!(t.check(), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
    t.rm("etc/grub.d");
    assert_eq!(t.check(), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
    // Ubuntu's cloud-image script is not a known one on Debian.
    t.put(
        &format!(
            "etc/grub.d/{}",
            bootcfg::TRACK_INITRDLESS_BOOT_FALLBACK_NAME
        ),
        "x",
    );
    assert_eq!(t.check(), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
    // The same host as Ubuntu passes: only the row differs.
    t.rm(&format!(
        "etc/grub.d/{}",
        bootcfg::TRACK_INITRDLESS_BOOT_FALLBACK_NAME
    ));
    t.put(
        "usr/lib/os-release",
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
    );
    assert_eq!(t.check(), Ok(()));
    // Each new detail may be kept in a hand-off.
    for d in [
        bootcfg::LOADER_INFO_NOT_MEASURED,
        bootcfg::GRUBENV_NOT_MEASURED,
        bootcfg::GRUB_D_NOT_MEASURED,
        bootcfg::GRUB_D_CUSTOM_NOT_MEASURED,
    ] {
        assert!(pezate_exec::boot::UNKNOWN_DETAILS.contains(&d), "{d}");
        assert!(bootcfg::UNKNOWN_DETAILS.contains(&d), "{d}");
    }
}

/// os-release on gate 1, read as the security-update gate reads it:
/// Ubuntu passes on 24.04 only (the release its values were measured
/// on), quoted or not; Ubuntu 26.04, which that gate knows, is refused
/// by name; any other release, or a missing or repeated `VERSION_ID`, is
/// unknown `os`, as a missing or repeated `ID` is. Debian 12 and 13 are
/// still refused by their not-measured details.
#[test]
fn only_measured_releases_pass() {
    let t = form_a("release");
    assert_eq!(t.check(), Ok(()));
    for ok in [
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=\"noble\"\n",
        "VERSION_ID='24.04'\nID=\"ubuntu\"\nVERSION_CODENAME=noble\n",
    ] {
        t.put("usr/lib/os-release", ok);
        assert_eq!(t.check(), Ok(()), "{ok}");
    }
    for v in ["26.04", "\"26.04\""] {
        let os = format!("NAME=\"Ubuntu\"\nVERSION_ID={v}\nVERSION_CODENAME=resolute\nID=ubuntu\n");
        t.put("usr/lib/os-release", &os);
        assert_eq!(
            t.check(),
            Err((UNKNOWN, bootcfg::RELEASE_NOT_MEASURED)),
            "{os}"
        );
    }
    for os in [
        "ID=ubuntu\nVERSION_ID=22.04\nVERSION_CODENAME=jammy\n",
        "ID=ubuntu\nVERSION_ID=25.10\nVERSION_CODENAME=questing\n",
        "ID=ubuntu\nVERSION_ID=\"24.10\"\nVERSION_CODENAME=oracular\n",
        "ID=ubuntu\nVERSION_ID=24.04.1\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_CODENAME=noble\n",
        "NAME=\"Ubuntu\"\nID=ubuntu\nID_LIKE=debian\n",
        "ID=ubuntu\nVERSION_ID=24.04\n",
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_ID=26.04\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        "ID=debian\nVERSION_ID=11\nVERSION_CODENAME=bullseye\n",
    ] {
        t.put("usr/lib/os-release", os);
        assert_eq!(t.check(), Err((UNKNOWN, "os")), "{os}");
    }
    for os in [
        "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
        "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
    ] {
        t.put("usr/lib/os-release", os);
        assert_eq!(
            t.check(),
            Err((UNKNOWN, bootcfg::LOADER_INFO_NOT_MEASURED)),
            "{os}"
        );
    }
    assert!(bootcfg::UNKNOWN_DETAILS.contains(&bootcfg::RELEASE_NOT_MEASURED));
    assert!(pezate_exec::boot::UNKNOWN_DETAILS.contains(&bootcfg::RELEASE_NOT_MEASURED));
}

/// gate 1's `/etc/grub.d` check on a row whose names are measured but
/// whose `40_custom` is not: any `40_custom` is refused by name, and the
/// scripts no package owns are only the row's own.
#[test]
fn a_row_without_a_measured_40_custom_refuses_it() {
    let names: &'static [&'static str] = &["10_linux", "40_custom"];
    let row = bootcfg::Distro {
        grub_d_names: Some(names),
        ..bootcfg::DEBIAN
    };
    let t = form_a("row-40");
    let owner = std::fs::metadata("/proc/self").unwrap().uid();
    let fd = bootfiles::open_root(&t.root).unwrap();
    for name in ["00_header", "30_os-prober", "README"] {
        t.rm(&format!("etc/grub.d/{name}"));
    }
    assert_eq!(
        check_grub_d(&fd, owner, &row),
        Err(Finding::unknown(bootcfg::GRUB_D_CUSTOM_NOT_MEASURED))
    );
    t.rm("etc/grub.d/40_custom");
    assert_eq!(check_grub_d(&fd, owner, &row), Ok(()));
    assert_eq!(check_grub_d(&fd, owner, &bootcfg::UBUNTU), Ok(()));
}

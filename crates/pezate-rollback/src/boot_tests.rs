// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use pezate_rollback_host::bootcfg::{PINNED, ROOT_NOT_DEFAULT, UNKNOWN};

use super::*;

pub(crate) const UUID: &str = "0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f";
pub(crate) const TOP: &str = "29 1 0:26 / / rw,relatime shared:1 - btrfs /dev/vda2 rw,relatime,ssd,space_cache=v2,subvolid=5,subvol=/\n";
const H09_ROOT: &str = "29 1 0:26 /@ / rw,relatime shared:1 - btrfs /dev/vda2 rw,relatime,ssd,space_cache=v2,subvolid=256,subvol=/@\n";
const SNAP_ROOT: &str = "29 1 0:26 /.snapshots/3/snapshot / rw - btrfs /dev/vda2 rw,subvolid=262,subvol=/.snapshots/3/snapshot\n";
const ESP: &str =
    "40 29 252:1 / /boot/efi rw,relatime shared:30 - vfat /dev/vda1 rw,fmask=0077,dmask=0077\n";
const AUTOFS: &str = "39 29 0:50 / /boot/efi rw,relatime shared:31 - autofs systemd-1 rw,fd=1\n";
const PROC: &str = "23 29 0:21 / /proc rw,nosuid shared:12 - proc proc rw\n";

/// A test VM's `LoaderInfo`: attributes, then `GRUB 2.12-1ubuntu7.3`.
fn loader_info(value: &str) -> Vec<u8> {
    let mut v = vec![0x06, 0, 0, 0];
    for u in value.encode_utf16().chain([0]) {
        v.extend_from_slice(&u.to_le_bytes());
    }
    v
}

pub(crate) fn esp_cfg(uuid: &str, prefix: &str) -> String {
    format!(
        "search.fs_uuid {uuid} root hd0,gpt2 \nset prefix=($root)'{prefix}'\nconfigfile $prefix/grub.cfg\n"
    )
}

/// A hand-written `grub.cfg`: only the shapes the checks read (an
/// environment load, `vt_handoff` assignments, one entry with `search`,
/// `linux` and `initrd`, and the custom include). The kernel version is
/// made up; the UUID is [`UUID`].
pub(crate) const GRUB_CFG: &str = r#"# Hand-written test stand-in.
if [ -s $prefix/grubenv ]; then
  load_env
fi
if [ "${quiet_boot}" = "1" ]; then
	set vt_handoff=vt.handoff=7
else
	set vt_handoff=
fi
menuentry 'Test Linux' --class test $menuentry_id_option 'test-simple' {
	search --no-floppy --fs-uuid --set=root 0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f
	linux	/boot/vmlinuz-9.9.1-test root=UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f ro  quiet $vt_handoff
	initrd	/boot/initrd.img-9.9.1-test
}
source ${config_directory}/custom.cfg
"#;

fn grubenv(lines: &str) -> Vec<u8> {
    let mut v = format!("# GRUB Environment Block\n{lines}").into_bytes();
    v.resize(1024, b'#');
    v
}

/// A fake root of the one accepted shape (form A): Ubuntu, UEFI, GRUB,
/// `/` the top level, the ESP at `/boot/efi`. Removed when dropped.
pub(crate) struct Tree {
    pub(crate) root: PathBuf,
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

impl Tree {
    pub(crate) fn put(&self, rel: &str, bytes: impl AsRef<[u8]>) {
        let p = self.root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    pub(crate) fn rm(&self, rel: &str) {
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

    pub(crate) fn mounts(&self, text: &str) {
        self.put("proc/self/mountinfo", text);
    }

    pub(crate) fn gate(&self) -> BootFiles {
        BootFiles {
            root: self.root.clone(),
            owner: std::fs::metadata("/proc/self").unwrap().uid(),
            esp_timeout: Duration::from_secs(10),
            // The test tree is not on vfat: the type it is on.
            esp_fs_type: bootfiles::place(bootfiles::open_root(&self.root).unwrap())
                .unwrap()
                .fs_type,
            compare_limits: crate::boot_compare::LIMITS,
            subvolume_checks: false,
            root_fsid: None,
        }
    }

    /// The snapshot `n` as snapper would have taken it of this tree: its
    /// `boot` a copy of the tree's `boot`, the ESP an empty `efi`.
    pub(crate) fn snapshot(&self, n: u32) {
        let to = self.root.join(format!(".snapshots/{n}/snapshot/boot"));
        let _ = std::fs::remove_dir_all(&to);
        copy_tree(&self.root.join("boot"), &to);
        std::fs::remove_dir_all(to.join("efi")).unwrap();
        std::fs::create_dir(to.join("efi")).unwrap();
    }
}

/// `from` copied to `to`: directories, files (with their modes) and links.
pub(crate) fn copy_tree(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    let m = std::fs::symlink_metadata(from).unwrap();
    std::fs::set_permissions(to, m.permissions()).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let (src, dst) = (e.path(), to.join(e.file_name()));
        let t = e.file_type().unwrap();
        if t.is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&src).unwrap(), &dst).unwrap();
        } else if t.is_dir() {
            copy_tree(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

pub(crate) fn form_a(tag: &str) -> Tree {
    let root = std::env::temp_dir().join(format!("pezate-boot-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let t = Tree { root };
    t.mounts(&format!("{PROC}{TOP}{ESP}"));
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
    t.mkdir(&format!("sys/fs/btrfs/{UUID}/devices/vda2"));
    t.mkdir("sys/fs/btrfs/features");
    t.put("boot/efi/EFI/ubuntu/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    t.put("boot/efi/EFI/ubuntu/shimx64.efi", "x");
    t.put("boot/efi/EFI/ubuntu/BOOTX64.CSV", "x");
    t.put("boot/efi/EFI/BOOT/BOOTX64.EFI", "x");
    t.put("boot/grub/grub.cfg", GRUB_CFG);
    t.put("boot/grub/grubenv", grubenv("recordfail=1\n"));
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
    t.put("etc/grub.d/41_custom", CUSTOM_41);
    t.put("etc/grub.d/40_custom", CUSTOM_40);
    t.put(
        "etc/initramfs-tools/initramfs.conf",
        "MODULES=most\nBUSYBOX=auto\nCOMPRESS=zstd\n",
    );
    t.put("etc/initramfs-tools/conf.d/resume", "RESUME=none\n");
    // The snapshot the tests in `tests.rs` roll back to, taken of it.
    t.snapshot(42);
    t
}

/// A stand-in for `/etc/grub.d/40_custom` with no entries: the two
/// lines the check reads, then only a comment line.
pub(crate) const CUSTOM_40: &str = "#!/bin/sh\nexec tail -n +3 $0\n# Hand-written test stand-in: comment lines only, no entries.\n";
const CUSTOM_41: &str = "#!/bin/sh\ncat <<EOF\necho no entries\nEOF\n";

fn code(t: &Tree, default_id: u64) -> Result<(), (&'static str, &'static str)> {
    t.gate()
        .check(default_id)
        .map_err(|f| (f.code, f.detail.unwrap()))
}

#[test]
fn form_a_is_accepted() {
    let t = form_a("ok");
    assert_eq!(code(&t, 5), Ok(()));
    // Without LoaderInfo (an older GRUB), grubenv, default/grub(.d).
    t.rm(&format!(
        "sys/firmware/efi/efivars/{}",
        bootcfg::LOADER_INFO
    ));
    t.rm("boot/grub/grubenv");
    t.rm("etc/default/grub");
    t.rm("etc/default/grub.d");
    assert_eq!(code(&t, 5), Ok(()));
    // grub.cfg 0600, as Ubuntu 24.04 has it.
    std::fs::set_permissions(
        t.root.join("boot/grub/grub.cfg"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(code(&t, 5), Ok(()));
    // An automounted ESP, reached.
    t.mounts(&format!("{TOP}{AUTOFS}{ESP}"));
    assert_eq!(code(&t, 5), Ok(()));
    // `/` on a device-mapper device.
    t.mounts(&format!(
        "{}{ESP}",
        TOP.replace("/dev/vda2", "/dev/mapper/ubuntu--vg-root")
    ));
    t.rm(&format!("sys/fs/btrfs/{UUID}/devices/vda2"));
    t.mkdir(&format!("sys/fs/btrfs/{UUID}/devices/dm-1"));
    t.put("sys/block/dm-0/dm/name", "other\n");
    t.put("sys/block/dm-1/dm/name", "ubuntu--vg-root\n");
    t.mkdir("sys/block/vda");
    assert_eq!(code(&t, 5), Ok(()));
}

#[test]
fn subvolumes_and_mounts() {
    let t = form_a("subvol");
    // Form B (h09): `@` mounted, the default 5.
    t.mounts(&format!("{H09_ROOT}{ESP}"));
    assert_eq!(code(&t, 5), Err((ROOT_NOT_DEFAULT, "id")));
    // The default set elsewhere.
    t.mounts(&format!("{TOP}{ESP}"));
    assert_eq!(code(&t, 262), Err((ROOT_NOT_DEFAULT, "id")));
    // Form A after one rollback.
    t.mounts(&format!("{SNAP_ROOT}{ESP}"));
    assert_eq!(code(&t, 262), Err((PINNED, "next_update_pins")));
    // A separate /boot.
    t.mounts(&format!(
        "{TOP}42 29 252:3 / /boot rw - ext4 /dev/vda3 rw\n{ESP}"
    ));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "separate_boot")));
    // The ESP not mounted, only the automount, or not vfat.
    for m in [
        TOP.to_string(),
        format!("{TOP}{AUTOFS}"),
        format!("{TOP}40 29 252:1 / /boot/efi rw - ext4 /dev/vda1 rw\n"),
    ] {
        t.mounts(&m);
        assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_not_mounted")), "{m}");
    }
    // Unreadable or odd mountinfo.
    t.mounts("garbage");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "mountinfo")));
    t.rm("proc/self/mountinfo");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "mountinfo")));
}

#[test]
fn system_and_loader() {
    let t = form_a("loader");
    // Debian is a row: refused further on, by name (see the Debian tests).
    t.put(
        "usr/lib/os-release",
        "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
    );
    assert_eq!(
        code(&t, 5),
        Err((UNKNOWN, bootcfg::LOADER_INFO_NOT_MEASURED))
    );
    t.put("usr/lib/os-release", "ID=Ubuntu\n");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "os")));
    t.put("usr/lib/os-release", "ID=fedora\nID_LIKE=ubuntu\n");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "os")));
    t.rm("usr/lib/os-release");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "os")));
    t.put(
        "usr/lib/os-release",
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
    );
    assert_eq!(code(&t, 5), Ok(()));

    let li = format!("sys/firmware/efi/efivars/{}", bootcfg::LOADER_INFO);
    t.put(&li, loader_info("systemd-boot 255.4"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "systemd_boot")));
    t.put(&li, loader_info("rEFInd"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "efivars_unreadable")));
    t.put(&li, [6, 0, 0, 0, b'G', 0, b'R']);
    assert_eq!(code(&t, 5), Err((UNKNOWN, "efivars_unreadable")));
    t.rm("sys/firmware/efi/efivars");
    t.mkdir("sys/firmware/efi/efivars");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "efivars_unreadable")));
    t.rm("sys/firmware/efi");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "bios")));
}

#[test]
fn other_loaders() {
    for trace in [
        "boot/loader/entries/x.conf",
        "efi/loader/loader.conf",
        "etc/kernel/cmdline",
        "etc/kernel/install.conf",
        "boot/efi/loader/loader.conf",
        "boot/efi/EFI/Linux/ubuntu-6.8.efi",
    ] {
        let t = form_a("other");
        t.put(trace, "x");
        assert_eq!(code(&t, 5), Err((UNKNOWN, "other_loader")), "{trace}");
    }
    // EFI/Linux without an image is not a trace.
    let t = form_a("other-empty");
    t.put("boot/efi/EFI/Linux/readme.txt", "x");
    assert_eq!(code(&t, 5), Ok(()));
}

#[test]
fn the_esp() {
    let t = form_a("esp");
    let cfg = "boot/efi/EFI/ubuntu/grub.cfg";
    // The prefix of a `@` layout, another UUID, another shape.
    for (bad, detail) in [
        (esp_cfg(UUID, "/@/boot/grub"), "grub_prefix_path"),
        (
            esp_cfg("11111111-2222-3333-4444-555555555555", "/boot/grub"),
            "grub_prefix_uuid",
        ),
        (
            format!("{}linux /x\n", esp_cfg(UUID, "/boot/grub")),
            "grub_prefix",
        ),
    ] {
        t.put(cfg, &bad);
        assert_eq!(code(&t, 5), Err((UNKNOWN, detail)), "{bad}");
    }
    // Every EFI/*/grub.cfg must agree.
    t.put(cfg, esp_cfg(UUID, "/boot/grub"));
    t.put("boot/efi/EFI/BOOT/grub.cfg", esp_cfg(UUID, "/@/boot/grub"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_prefix_path")));
    t.rm("boot/efi/EFI/BOOT/grub.cfg");
    // None at all.
    t.rm(cfg);
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_grub_cfg_missing")));
    // A link.
    std::os::unix::fs::symlink(t.root.join("boot/grub/grub.cfg"), t.root.join(cfg)).unwrap();
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_unreadable")));
    // No EFI directory.
    t.rm("boot/efi/EFI");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_unreadable")));
}

#[test]
fn the_root_uuid() {
    let t = form_a("uuid");
    // Two file systems claim the device.
    t.mkdir("sys/fs/btrfs/11111111-2222-3333-4444-555555555555/devices/vda2");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "root_uuid")));
    t.rm("sys/fs/btrfs/11111111-2222-3333-4444-555555555555");
    // None does.
    t.rm(&format!("sys/fs/btrfs/{UUID}/devices/vda2"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "root_uuid")));
    // A source that is not a plain device.
    t.mounts(&format!(
        "{}{ESP}",
        TOP.replace("/dev/vda2", "/dev/disk/by-uuid/x")
    ));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "root_uuid")));
}

#[test]
fn gate_2_keeps_the_fsid_it_accepted() {
    // Gate 3 compares a `.snapshots` mount of its own with this value.
    let t = form_a("fsid");
    let mut g = t.gate();
    assert_eq!(g.root_fsid, None);
    assert_eq!(g.check(5).map_err(|f| f.code), Ok(()));
    assert_eq!(g.root_fsid.as_deref(), Some(UUID));
    // A gate 2 that fails leaves none behind.
    t.rm(&format!("sys/fs/btrfs/{UUID}/devices/vda2"));
    assert!(g.check(5).is_err());
    assert_eq!(g.root_fsid, None);
}

#[test]
fn what_grub_reads() {
    let t = form_a("grub");
    let g = "boot/grub/grub.cfg";
    // The h09 shape: GRUB's own rootflags=subvol=@.
    t.put(g, GRUB_CFG.replace(" ro ", " ro rootflags=subvol=@ "));
    assert_eq!(code(&t, 5), Err((PINNED, "grub_cfg")));
    t.put(g, GRUB_CFG.replace("$vt_handoff", "$extra"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_cfg_variable")));
    // Booting by PARTUUID (GRUB_FORCE_PARTUUID written into grub.cfg,
    // also after the setting was removed without update-grub).
    assert!(GRUB_CFG.contains("root=UUID="));
    t.put(g, GRUB_CFG.replace("root=UUID=", "root=PARTUUID="));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "force_partuuid")));
    t.put(g, format!("{GRUB_CFG}blscfg\n"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "blscfg")));
    t.put(g, GRUB_CFG);
    std::fs::set_permissions(t.root.join(g), std::fs::Permissions::from_mode(0o664)).unwrap();
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_cfg_unreadable")));
    t.rm(g);
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_cfg_unreadable")));
    t.put(g, GRUB_CFG);
    t.put("boot/grub/custom.cfg", "menuentry x {\n}\n");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "custom_cfg")));
    t.rm("boot/grub/custom.cfg");
    t.put(
        "boot/grub/grubenv",
        grubenv("kernelopts=rootflags=subvol=@\n"),
    );
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grubenv")));
    t.put("boot/grub/grubenv", grubenv("saved_entry=subvol\n"));
    assert_eq!(code(&t, 5), Err((PINNED, "grubenv")));
}

#[test]
fn what_update_grub_reads() {
    let t = form_a("update");
    // h09's fstab.
    t.put(
        "etc/fstab",
        format!("UUID={UUID} / btrfs defaults,subvol=@ 0 1\n"),
    );
    assert_eq!(code(&t, 5), Err((PINNED, "fstab")));
    t.rm("etc/fstab");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "fstab_unreadable")));
    t.put("etc/fstab", format!("UUID={UUID} / btrfs defaults 0 1\n"));
    assert_eq!(code(&t, 5), Ok(()));
    t.put(
        "etc/default/grub",
        "GRUB_CMDLINE_LINUX=\"rootflags=subvol=@\"\n",
    );
    assert_eq!(code(&t, 5), Err((PINNED, "default_grub")));
    t.put("etc/default/grub", "GRUB_DEFAULT=0\n");
    t.put(
        "etc/default/grub.d/90-pin.cfg",
        "GRUB_CMDLINE_LINUX=subvolid=256\n",
    );
    assert_eq!(code(&t, 5), Err((PINNED, "default_grub")));
    // Only `*.cfg` is read by update-grub.
    t.rm("etc/default/grub.d/90-pin.cfg");
    t.put("etc/default/grub.d/90-pin.cfg.dpkg-old", "subvol\n");
    assert_eq!(code(&t, 5), Ok(()));
    for i in 0..bootcfg::MAX_DEFAULT_GRUB_FILES {
        t.put(&format!("etc/default/grub.d/{i:02}.cfg"), "X=1\n");
    }
    assert_eq!(code(&t, 5), Err((UNKNOWN, "default_grub_unreadable")));
}

#[test]
fn the_timeout() {
    assert_eq!(with_timeout(Duration::from_secs(5), || 7), Some(7));
    let slow = with_timeout(Duration::from_millis(20), || {
        std::thread::sleep(Duration::from_secs(2));
        7
    });
    assert_eq!(slow, None);
}

#[test]
fn the_codes_and_details_are_known() {
    use pezate_rollback_host::bootcfg::{
        PINNED_DETAILS, ROOT_NOT_DEFAULT_DETAILS, UNKNOWN_DETAILS,
    };
    // Every detail the tests above met is in the lists.
    for d in [
        "next_update_pins",
        "grub_cfg",
        "fstab",
        "grubenv",
        "default_grub",
        "grub_d",
        "initramfs",
    ] {
        assert!(PINNED_DETAILS.contains(&d), "{d}");
    }
    assert_eq!(ROOT_NOT_DEFAULT_DETAILS, ["id"]);
    for d in [
        "separate_boot",
        "esp_not_mounted",
        "mountinfo",
        "os",
        "systemd_boot",
        "efivars_unreadable",
        "bios",
        "other_loader",
        "grub_prefix",
        "grub_prefix_uuid",
        "grub_prefix_path",
        "esp_grub_cfg_missing",
        "esp_fallback_grub_without_cfg",
        "esp_image_too_large",
        "esp_unreadable",
        "root_uuid",
        "grub_cfg_variable",
        "blscfg",
        "grub_cfg_unreadable",
        "custom_cfg",
        "grubenv",
        "fstab_unreadable",
        "default_grub_unreadable",
        "esp_timeout",
        "boot_mount",
        "grub_d_unknown",
        "grub_d_custom",
        "initramfs_unreadable",
    ] {
        assert!(UNKNOWN_DETAILS.contains(&d), "{d}");
    }
}

#[test]
fn review_m_b_grub_d_and_initramfs() {
    let t = form_a("grubd");
    // A script of a person's, or a backup, in /etc/grub.d.
    for name in ["06_mine", "10_linux.dpkg-old", "40_custom~"] {
        t.put(&format!("etc/grub.d/{name}"), "#!/bin/sh\n");
        assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_d_unknown")), "{name}");
        t.rm(&format!("etc/grub.d/{name}"));
    }
    assert_eq!(code(&t, 5), Ok(()));
    // 40_custom with an entry.
    t.put(
        "etc/grub.d/40_custom",
        format!("{CUSTOM_40}menuentry x {{\n linux /vmlinuz rootflags=subvolid=5\n}}\n"),
    );
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_d_custom")));
    t.put("etc/grub.d/40_custom", CUSTOM_40);
    // 41_custom with a pin.
    t.put(
        "etc/grub.d/41_custom",
        "#!/bin/sh\necho rootflags=subvol=/\n",
    );
    assert_eq!(code(&t, 5), Err((PINNED, "grub_d")));
    t.rm("etc/grub.d");
    assert_eq!(code(&t, 5), Ok(()));
    // initramfs-tools: ROOTFLAGS in any of the files, comments included.
    for rel in [
        "etc/initramfs-tools/initramfs.conf",
        "etc/initramfs-tools/conf.d/pin",
        "usr/share/initramfs-tools/conf.d/pin",
    ] {
        let t = form_a("initramfs");
        t.put(rel, "ROOTFLAGS=\"-o subvolid=5\"\n");
        assert_eq!(code(&t, 5), Err((PINNED, "initramfs")), "{rel}");
        t.put(rel, "# ROOTFLAGS=\"-o subvol=/\"\n");
        assert_eq!(code(&t, 5), Err((PINNED, "initramfs")), "{rel}");
    }
    let t = form_a("initramfs-link");
    std::os::unix::fs::symlink("/dev/null", t.root.join("etc/initramfs-tools/conf.d/x")).unwrap();
    assert_eq!(code(&t, 5), Err((UNKNOWN, "initramfs_unreadable")));
}

#[test]
fn review_m_c_a_grub_image_needs_its_cfg() {
    let t = form_a("grubimg");
    // A GRUB image without grub.cfg: its built-in prefix is not seen.
    t.put("boot/efi/EFI/other/grubx64.efi", "x");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_grub_cfg_missing")));
    t.put("boot/efi/EFI/other/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    assert_eq!(code(&t, 5), Ok(()));
    t.rm("boot/efi/EFI/ubuntu/grub.cfg");
    t.put("boot/efi/EFI/ubuntu/GRUBAA64.EFI", "x");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_grub_cfg_missing")));
    // A file directly under EFI/ is not a loader's directory.
    let t = form_a("efifile");
    t.put("boot/efi/EFI/stray.txt", "x");
    assert_eq!(code(&t, 5), Ok(()));
}

#[test]
fn review_l_c_mounts_and_devices() {
    let t = form_a("bootmount");
    for point in ["/boot/grub", "/boot/efi/EFI"] {
        t.mounts(&format!(
            "{TOP}{ESP}50 29 0:60 / {point} rw - tmpfs tmpfs rw\n"
        ));
        assert_eq!(code(&t, 5), Err((UNKNOWN, "boot_mount")), "{point}");
    }
    t.mounts(&format!("{TOP}{ESP}"));
    // The ESP's files not on the expected file system type.
    let mut g = t.gate();
    g.esp_fs_type = bootfiles::MSDOS_SUPER_MAGIC;
    assert_eq!(
        g.check(5).map_err(|f| f.detail.unwrap()),
        Err("esp_not_mounted")
    );
    assert_eq!(BootFiles::production().esp_fs_type, 0x4d44);
}

#[test]
fn review_l_d_more_loaders() {
    for trace in [
        "boot/refind_linux.conf",
        "boot/efi/EFI/refind/refind_x64.efi",
        "boot/efi/EFI/systemd/systemd-bootx64.efi",
    ] {
        let t = form_a("loaders2");
        t.put(trace, "x");
        assert_eq!(code(&t, 5), Err((UNKNOWN, "other_loader")), "{trace}");
    }
}

/// The files of a stock Ubuntu 24.04 install, from the installer images
/// (kept with the parsers: `pezate-exec-host/tests/fixtures/ub24-installer`,
/// see its README.txt).
struct Installer {
    name: &'static str,
    uuid: &'static str,
    grub_cfg: &'static [u8],
    esp_grub_cfg: &'static [u8],
    default_grub: &'static [u8],
    fstab: &'static [u8],
    mountinfo: &'static [u8],
    grub_d: &'static str,
    esp_files: &'static str,
}

macro_rules! installer {
    ($name:literal, $uuid:literal) => {
        Installer {
            name: $name,
            uuid: $uuid,
            grub_cfg: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/grub.cfg"
            )),
            esp_grub_cfg: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/esp-grub.cfg"
            )),
            default_grub: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/default-grub"
            )),
            fstab: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/fstab"
            )),
            mountinfo: include_bytes!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/mountinfo"
            )),
            grub_d: include_str!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/grub.d.txt"
            )),
            esp_files: include_str!(concat!(
                "../../pezate-exec-host/tests/fixtures/ub24-installer/",
                $name,
                "/esp-files.txt"
            )),
        }
    };
}

const UB24_SERVER: Installer = installer!("server", "5e7e0000-0000-4000-8000-000000000001");
const UB24_DESKTOP: Installer = installer!("desktop", "de5c0000-0000-4000-8000-000000000002");

/// A stand-in for `/etc/grub.d/41_custom` (not captured): hand-written,
/// no `subvol`, which is all the check reads.
const STOCK_41: &str = "#!/bin/sh\n# Hand-written test stand-in.\ncat <<EOF\nsource \\${config_directory}/custom.cfg\nEOF\n";

/// A fake root of a stock Ubuntu 24.04 install made by the installer
/// image `img`: its captured files, and what was not captured as
/// hand-written stand-ins.
fn installer(tag: &str, img: &Installer) -> Tree {
    let root = std::env::temp_dir().join(format!(
        "pezate-boot-ub24-{}-{tag}-{}",
        img.name,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let t = Tree { root };
    t.mounts(std::str::from_utf8(img.mountinfo).unwrap());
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
    t.mkdir(&format!("sys/fs/btrfs/{}/devices/vda2", img.uuid));
    t.mkdir("sys/fs/btrfs/features");
    // The ESP as found: the captured grub.cfg, stand-ins for the images.
    for f in img.esp_files.lines() {
        if f == "EFI/ubuntu/grub.cfg" {
            t.put(&format!("boot/efi/{f}"), img.esp_grub_cfg);
        } else {
            t.put(&format!("boot/efi/{f}"), "x");
        }
    }
    t.put("boot/grub/grub.cfg", img.grub_cfg);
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
fn ub24_installer_images_pass_gate2() {
    for img in [&UB24_SERVER, &UB24_DESKTOP] {
        let t = installer("ok", img);
        assert_eq!(code(&t, 5), Ok(()), "{}", img.name);
        // grub.cfg 0600, as Ubuntu has it.
        std::fs::set_permissions(
            t.root.join("boot/grub/grub.cfg"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(code(&t, 5), Ok(()), "{}", img.name);
        // The default set to another subvolume.
        assert_eq!(code(&t, 256), Err((ROOT_NOT_DEFAULT, "id")), "{}", img.name);
    }
}

#[test]
fn ub24_installer_desktop_with_a_pin_is_refused() {
    let img = &UB24_DESKTOP;
    let cfg = std::str::from_utf8(img.grub_cfg).unwrap();
    // rootflags=subvol= in the default entry, beside `$vt_handoff`, and
    // in a memtest86+ entry.
    for (line, pinned_line) in [
        (
            " ro  quiet splash $vt_handoff",
            " ro rootflags=subvol=@  quiet splash $vt_handoff",
        ),
        (
            "linux   /boot/memtest86+x64.efi console=ttyS0,115200",
            "linux   /boot/memtest86+x64.efi console=ttyS0,115200 rootflags=subvol=/",
        ),
    ] {
        let t = installer("pin", img);
        assert!(cfg.contains(line), "{line}");
        t.put("boot/grub/grub.cfg", cfg.replacen(line, pinned_line, 1));
        assert_eq!(code(&t, 5), Err((PINNED, "grub_cfg")), "{line}");
    }
    // The ESP pointing at `@`'s /boot/grub.
    let t = installer("esp", img);
    let esp = std::str::from_utf8(img.esp_grub_cfg).unwrap();
    t.put(
        "boot/efi/EFI/ubuntu/grub.cfg",
        esp.replace("'/boot/grub'", "'/@/boot/grub'"),
    );
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_prefix_path")));
    // A script beside the stock ones in /etc/grub.d.
    let t = installer("grubd", img);
    t.put("etc/grub.d/20_memtest86+.bak", "#!/bin/sh\n");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_d_unknown")));
}

#[test]
fn the_cloud_image_track_script_is_checked_by_gate2() {
    // No package owns it, so gate 2 checks its bytes as gate 1 does: an
    // unknown content under the known name is refused. (The real script
    // is matched by size and digest and is not kept in this repository.)
    let t = form_a("track");
    assert_eq!(code(&t, 5), Ok(()));
    let name = format!(
        "etc/grub.d/{}",
        pezate_rollback_host::bootcfg::TRACK_INITRDLESS_BOOT_FALLBACK_NAME
    );
    t.put(&name, "#!/bin/sh\ncat <<\"EOF\"\nset x=1\nEOF\n");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_d_unknown")));
    t.rm(&name);
    assert_eq!(code(&t, 5), Ok(()));
}

/// The ESP of the Ubuntu 24.04 cloud image (a test VM, form A): `EFI/BOOT`
/// holds shim, MokManager and a copy of GRUB, but no `grub.cfg`.
const CLOUD_ESP_FILES: &[&str] = &[
    "EFI/ubuntu/grubx64.efi",
    "EFI/ubuntu/shimx64.efi",
    "EFI/ubuntu/mmx64.efi",
    "EFI/ubuntu/BOOTX64.CSV",
    "EFI/BOOT/BOOTX64.EFI",
    "EFI/BOOT/mmx64.efi",
    "EFI/BOOT/grubx64.efi",
];
/// Stand-in for the signed GRUB image.
const GRUB_IMAGE: &[u8] = b"MZ signed grub stand-in";

/// Form A with the cloud image's ESP, as captured (the search line with
/// its trailing space, no hint).
fn cloud(tag: &str) -> Tree {
    let t = form_a(tag);
    t.rm("boot/efi/EFI");
    for f in CLOUD_ESP_FILES {
        let body: &[u8] = if f.ends_with("grubx64.efi") {
            GRUB_IMAGE
        } else {
            b"x"
        };
        t.put(&format!("boot/efi/{f}"), body);
    }
    t.put(
        "boot/efi/EFI/ubuntu/grub.cfg",
        format!(
            "search.fs_uuid {UUID} root \nset prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg\n"
        ),
    );
    t
}

/// The ESP read with the fallback acceptance off (what
/// [`ACCEPT_FALLBACK_GRUB_WITHOUT_CFG`] `= false` does), as the gate reads it.
fn esp_off(t: &Tree) -> Result<(), (&'static str, &'static str)> {
    let g = t.gate();
    read_esp(&g.root, g.owner, g.esp_fs_type, &bootcfg::UBUNTU, false)
        .map(|_| ())
        .map_err(|f| (f.code, f.detail))
}

#[test]
fn cloud_esp_fallback_grub_is_accepted() {
    // The VM's first rollback (s95) was refused; the VM check since
    // confirmed this ESP boots through EFI/ubuntu/grub.cfg.
    const { assert!(ACCEPT_FALLBACK_GRUB_WITHOUT_CFG) };
    let t = cloud("cloud-acc");
    assert_eq!(code(&t, 5), Ok(()));
    // With the acceptance off: refused, with its own detail.
    assert_eq!(esp_off(&t), Err((UNKNOWN, "esp_fallback_grub_without_cfg")));
    // A grub.cfg in EFI/BOOT names the prefix: accepted either way.
    t.put("boot/efi/EFI/BOOT/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    assert_eq!(code(&t, 5), Ok(()));
    assert_eq!(esp_off(&t), Ok(()));
    // The installer's layout has no GRUB image there: accepted when off.
    for img in [&UB24_SERVER, &UB24_DESKTOP] {
        let t = installer("off", img);
        assert_eq!(esp_off(&t), Ok(()), "{}", img.name);
    }
}

#[test]
fn cloud_esp_fallback_grub_when_on() {
    // Identical images: accepted.
    let t = cloud("cloud-on");
    assert_eq!(code(&t, 5), Ok(()));
    let refused = |t: &Tree, what: &str| {
        assert_eq!(
            code(t, 5),
            Err((UNKNOWN, "esp_fallback_grub_without_cfg")),
            "{what}"
        );
    };
    // Same size, other bytes.
    let mut other = GRUB_IMAGE.to_vec();
    *other.last_mut().unwrap() ^= 1;
    t.put("boot/efi/EFI/BOOT/grubx64.efi", &other);
    refused(&t, "bytes");
    // Larger, and smaller.
    t.put("boot/efi/EFI/BOOT/grubx64.efi", [GRUB_IMAGE, b"x"].concat());
    refused(&t, "larger");
    t.put("boot/efi/EFI/BOOT/grubx64.efi", &GRUB_IMAGE[1..]);
    refused(&t, "smaller");
    // No such image in EFI/ubuntu.
    let t = cloud("cloud-missing");
    t.rm("boot/efi/EFI/ubuntu/grubx64.efi");
    refused(&t, "missing");
    // Every grub*.efi is compared, by its own name.
    let t = cloud("cloud-second");
    t.put("boot/efi/EFI/BOOT/grubaa64.efi", GRUB_IMAGE);
    refused(&t, "second image");
    t.put("boot/efi/EFI/ubuntu/grubaa64.efi", GRUB_IMAGE);
    assert_eq!(code(&t, 5), Ok(()));
    // No EFI/ubuntu/grub.cfg: its own GRUB image already refuses.
    let t = cloud("cloud-nocfg");
    t.rm("boot/efi/EFI/ubuntu/grub.cfg");
    t.put("boot/efi/EFI/other/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_grub_cfg_missing")));
    // A link in place of the copy.
    let t = cloud("cloud-link");
    t.rm("boot/efi/EFI/BOOT/grubx64.efi");
    std::os::unix::fs::symlink(
        t.root.join("boot/efi/EFI/ubuntu/grubx64.efi"),
        t.root.join("boot/efi/EFI/BOOT/grubx64.efi"),
    )
    .unwrap();
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_unreadable")));
    // Writable by others.
    let t = cloud("cloud-mode");
    std::fs::set_permissions(
        t.root.join("boot/efi/EFI/BOOT/grubx64.efi"),
        std::fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_unreadable")));
    // Another directory without grub.cfg is still refused.
    let t = cloud("cloud-otherdir");
    t.put("boot/efi/EFI/other/grubx64.efi", GRUB_IMAGE);
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_grub_cfg_missing")));
    // The uuid and the prefix are still compared.
    let t = cloud("cloud-uuid");
    t.put(
        "boot/efi/EFI/ubuntu/grub.cfg",
        esp_cfg("11111111-2222-3333-4444-555555555555", "/boot/grub"),
    );
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_prefix_uuid")));
}

/// Gate 2 fallback: with the acceptance on,
/// an `EFI/BOOT` with a GRUB image may hold only the removable path's
/// shim, MokManager and GRUB images, each identical to its `EFI/ubuntu`
/// counterpart.
#[test]
fn review_fallback_esp_holds_only_known_identical_files() {
    let refused = |t: &Tree, what: &str| {
        assert_eq!(
            code(t, 5),
            Err((UNKNOWN, "esp_fallback_grub_without_cfg")),
            "{what}"
        );
    };
    // EFI/ubuntu has neither grub.cfg nor a GRUB image: the copy has
    // nothing to be compared with, and its prefix is not seen.
    let t = cloud("rv-noubuntu");
    t.rm("boot/efi/EFI/ubuntu/grub.cfg");
    t.rm("boot/efi/EFI/ubuntu/grubx64.efi");
    t.put("boot/efi/EFI/other/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    refused(&t, "no ubuntu cfg nor image");
    // The directory named boot or Boot (vfat ignores case): the same rules.
    for dir in ["boot", "Boot"] {
        let t = cloud(&format!("rv-dir-{dir}"));
        std::fs::rename(
            t.root.join("boot/efi/EFI/BOOT"),
            t.root.join(format!("boot/efi/EFI/{dir}")),
        )
        .unwrap();
        assert_eq!(
            esp_off(&t),
            Err((UNKNOWN, "esp_fallback_grub_without_cfg")),
            "{dir}"
        );
        assert_eq!(code(&t, 5), Ok(()), "{dir}");
        t.put(&format!("boot/efi/EFI/{dir}/fbx64.efi"), b"x");
        refused(&t, dir);
    }
    // The fallback loader: shim would rebuild the boot entries.
    for name in ["fbx64.efi", "FBX64.EFI"] {
        let t = cloud("rv-fb");
        t.put(&format!("boot/efi/EFI/BOOT/{name}"), b"x");
        t.put(&format!("boot/efi/EFI/ubuntu/{name}"), b"x");
        refused(&t, name);
    }
    // An unknown file, and a directory.
    let t = cloud("rv-extra");
    t.put("boot/efi/EFI/BOOT/notes.txt", b"x");
    refused(&t, "extra file");
    let t = cloud("rv-subdir");
    t.mkdir("boot/efi/EFI/BOOT/sub");
    refused(&t, "subdirectory");
    // Names are matched without case.
    let t = cloud("rv-case");
    t.rm("boot/efi/EFI/BOOT/BOOTX64.EFI");
    t.rm("boot/efi/EFI/BOOT/mmx64.efi");
    t.put("boot/efi/EFI/BOOT/bootx64.efi", b"x");
    t.put("boot/efi/EFI/BOOT/MMX64.EFI", b"x");
    assert_eq!(code(&t, 5), Ok(()));
    // BOOTX64.EFI must be shim's bytes.
    let t = cloud("rv-shim");
    t.put("boot/efi/EFI/ubuntu/shimx64.efi", b"y");
    refused(&t, "shim differs");
    t.put("boot/efi/EFI/ubuntu/shimx64.efi", b"xx");
    refused(&t, "shim size differs");
    t.rm("boot/efi/EFI/ubuntu/shimx64.efi");
    refused(&t, "no shim in ubuntu");
    // And must be there.
    let t = cloud("rv-noloader");
    t.rm("boot/efi/EFI/BOOT/BOOTX64.EFI");
    refused(&t, "no loader");
    // MokManager, when present, must be identical; absent is fine.
    let t = cloud("rv-mm");
    t.put("boot/efi/EFI/ubuntu/mmx64.efi", b"y");
    refused(&t, "mm differs");
    t.rm("boot/efi/EFI/BOOT/mmx64.efi");
    assert_eq!(code(&t, 5), Ok(()));
}

#[test]
fn review_fallback_image_over_the_bound_is_too_large() {
    let big = |t: &Tree, rel: &str| {
        let f = std::fs::File::create(t.root.join(rel)).unwrap();
        // Sparse: the size is checked from st_size before any read.
        f.set_len(MAX_ESP_IMAGE as u64 + 1).unwrap();
    };
    for rel in [
        "boot/efi/EFI/ubuntu/grubx64.efi",
        "boot/efi/EFI/BOOT/grubx64.efi",
        "boot/efi/EFI/ubuntu/shimx64.efi",
    ] {
        let t = cloud("rv-big");
        big(&t, rel);
        assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_image_too_large")), "{rel}");
    }
    // Exactly at the bound is read and compared.
    let t = cloud("rv-bound");
    let image = vec![7u8; MAX_ESP_IMAGE];
    t.put("boot/efi/EFI/ubuntu/grubx64.efi", &image);
    t.put("boot/efi/EFI/BOOT/grubx64.efi", &image);
    assert_eq!(code(&t, 5), Ok(()));
}

/// Gate 2 fallback: every `EFI/BOOT`
/// without `grub.cfg` is checked, with or without a GRUB image, and the
/// stock installer's layout (shim, MokManager, `fbx64.efi`) still passes.
#[test]
fn review_every_removable_path_without_cfg_is_checked() {
    let refused = |t: &Tree, what: &str| {
        assert_eq!(
            code(t, 5),
            Err((UNKNOWN, "esp_fallback_grub_without_cfg")),
            "{what}"
        );
    };
    for img in [&UB24_SERVER, &UB24_DESKTOP] {
        let name = img.name;
        assert!(img.esp_files.contains("EFI/BOOT/fbx64.efi"), "{name}");
        assert!(!img.esp_files.contains("EFI/BOOT/grub"), "{name}");
        // The installer's BOOTX64.EFI must be shim's bytes.
        let t = installer("rm-shim", img);
        t.put("boot/efi/EFI/ubuntu/shimx64.efi", "y");
        refused(&t, name);
        // MokManager, too.
        let t = installer("rm-mm", img);
        t.put("boot/efi/EFI/ubuntu/mmx64.efi", "y");
        refused(&t, name);
        // GRUB itself as BOOTX64.EFI.
        let t = installer("rm-grub", img);
        t.put("boot/efi/EFI/ubuntu/grubx64.efi", GRUB_IMAGE);
        t.put("boot/efi/EFI/BOOT/BOOTX64.EFI", GRUB_IMAGE);
        refused(&t, name);
        // Without a GRUB image, EFI/ubuntu's boot entries are needed.
        let t = installer("rm-csv", img);
        t.rm("boot/efi/EFI/ubuntu/BOOTX64.CSV");
        refused(&t, name);
        t.put("boot/efi/EFI/ubuntu/bootx64.csv", "x");
        assert_eq!(code(&t, 5), Ok(()), "{name}");
        // The fallback loader beside a GRUB image: refused.
        let t = installer("rm-fbgrub", img);
        t.put("boot/efi/EFI/BOOT/grubx64.efi", "x");
        refused(&t, name);
        // An unknown file.
        let t = installer("rm-extra", img);
        t.put("boot/efi/EFI/BOOT/BOOTX64.CSV", "x");
        refused(&t, name);
        // Without the fallback loader: shim with nothing to start.
        let t = installer("rm-nofb", img);
        t.rm("boot/efi/EFI/BOOT/fbx64.efi");
        assert_eq!(code(&t, 5), Ok(()), "{name}");
        t.rm("boot/efi/EFI/BOOT/mmx64.efi");
        assert_eq!(code(&t, 5), Ok(()), "{name}");
        // The loader is still compared there, and the CSV still needed.
        t.rm("boot/efi/EFI/ubuntu/BOOTX64.CSV");
        refused(&t, "no csv, no fb");
        t.put("boot/efi/EFI/ubuntu/BOOTX64.CSV", "x");
        t.put("boot/efi/EFI/BOOT/BOOTX64.EFI", "y");
        refused(&t, name);
    }
    // BOOTX64.EFI alone (form A): compared with shim.
    let t = form_a("rm-alone");
    assert_eq!(code(&t, 5), Ok(()));
    t.put("boot/efi/EFI/BOOT/BOOTX64.EFI", "y");
    refused(&t, "alone, differs");
    t.put("boot/efi/EFI/BOOT/BOOTX64.EFI", "x");
    t.rm("boot/efi/EFI/ubuntu/BOOTX64.CSV");
    refused(&t, "alone, no csv");
    // An empty EFI/BOOT boots nothing: no CSV needed.
    let t = form_a("rm-empty");
    t.rm("boot/efi/EFI/BOOT/BOOTX64.EFI");
    t.rm("boot/efi/EFI/ubuntu/BOOTX64.CSV");
    assert_eq!(code(&t, 5), Ok(()));
    // The cloud layout (a GRUB image) needs no CSV either.
    let t = cloud("rm-cloud-nocsv");
    t.rm("boot/efi/EFI/ubuntu/BOOTX64.CSV");
    assert_eq!(code(&t, 5), Ok(()));
}

/// Gate 2 fallback: odd entries on the removable path.
#[test]
fn review_removable_path_odd_entries() {
    // BOOTX64.EFI a link to shim.
    let t = cloud("odd-link");
    t.rm("boot/efi/EFI/BOOT/BOOTX64.EFI");
    std::os::unix::fs::symlink(
        t.root.join("boot/efi/EFI/ubuntu/shimx64.efi"),
        t.root.join("boot/efi/EFI/BOOT/BOOTX64.EFI"),
    )
    .unwrap();
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_unreadable")));
    // A directory named grubx64.efi.
    let t = cloud("odd-dir");
    t.rm("boot/efi/EFI/BOOT/grubx64.efi");
    t.mkdir("boot/efi/EFI/BOOT/grubx64.efi");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_unreadable")));
    // MokManager only: no loader.
    let t = cloud("odd-mm");
    t.rm("boot/efi/EFI/BOOT/BOOTX64.EFI");
    t.rm("boot/efi/EFI/BOOT/grubx64.efi");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_fallback_grub_without_cfg")));
}

/// Gate 2 fallback: an `EFI/BOOT`
/// with `grub.cfg` holds only the same known names as one without, its
/// images identical to `EFI/ubuntu`'s, and no `fbx64.efi` beside a GRUB
/// image.
#[test]
fn review_removable_path_with_cfg_is_checked() {
    let refused = |t: &Tree, what: &str| {
        assert_eq!(
            code(t, 5),
            Err((UNKNOWN, "esp_fallback_grub_without_cfg")),
            "{what}"
        );
        assert_eq!(
            esp_off(t),
            Err((UNKNOWN, "esp_fallback_grub_without_cfg")),
            "{what} (off)"
        );
    };
    let cloud_cfg = |tag: &str| {
        let t = cloud(tag);
        t.put("boot/efi/EFI/BOOT/grub.cfg", esp_cfg(UUID, "/boot/grub"));
        assert_eq!(code(&t, 5), Ok(()), "{tag}");
        assert_eq!(esp_off(&t), Ok(()), "{tag} (off)");
        t
    };
    // Unknown names: a file, a directory, a CSV.
    let t = cloud_cfg("cfg-extra");
    t.put("boot/efi/EFI/BOOT/notes.txt", b"x");
    refused(&t, "extra file");
    let t = cloud_cfg("cfg-subdir");
    t.mkdir("boot/efi/EFI/BOOT/sub");
    refused(&t, "subdirectory");
    let t = cloud_cfg("cfg-csv");
    t.put("boot/efi/EFI/BOOT/BOOTX64.CSV", b"x");
    refused(&t, "csv");
    // The fallback loader beside a GRUB image.
    for name in ["fbx64.efi", "FBX64.EFI"] {
        let t = cloud_cfg("cfg-fb");
        t.put(&format!("boot/efi/EFI/BOOT/{name}"), b"x");
        refused(&t, name);
    }
    // Each image present must equal its EFI/ubuntu counterpart.
    let t = cloud_cfg("cfg-grub");
    t.put("boot/efi/EFI/BOOT/grubx64.efi", b"MZ another grub");
    refused(&t, "grub differs");
    let t = cloud_cfg("cfg-grub2");
    t.put("boot/efi/EFI/BOOT/grubaa64.efi", GRUB_IMAGE);
    refused(&t, "grub missing in ubuntu");
    let t = cloud_cfg("cfg-shim");
    t.put("boot/efi/EFI/BOOT/BOOTX64.EFI", b"y");
    refused(&t, "loader differs");
    let t = cloud_cfg("cfg-mm");
    t.put("boot/efi/EFI/ubuntu/mmx64.efi", b"y");
    refused(&t, "mm differs");
    // Names are matched without case.
    let t = cloud_cfg("cfg-case");
    // (A GRUB image is read from EFI/ubuntu by its own name, which only
    // vfat matches without case: not this test tree.)
    t.rm("boot/efi/EFI/BOOT/BOOTX64.EFI");
    t.rm("boot/efi/EFI/BOOT/mmx64.efi");
    t.put("boot/efi/EFI/BOOT/bootx64.efi", b"x");
    t.put("boot/efi/EFI/BOOT/MMX64.EFI", b"x");
    assert_eq!(code(&t, 5), Ok(()));
    // No image is required beside grub.cfg; no CSV either.
    let t = form_a("cfg-only");
    t.rm("boot/efi/EFI/BOOT/BOOTX64.EFI");
    t.rm("boot/efi/EFI/ubuntu/BOOTX64.CSV");
    t.put("boot/efi/EFI/BOOT/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    assert_eq!(code(&t, 5), Ok(()));
    // (a) grub.cfg, the loader and the fallback loader, no GRUB image,
    // no CSV in EFI/ubuntu: accepted (nothing is required beside
    // grub.cfg).
    let t = form_a("cfg-fb-nocsv");
    t.rm("boot/efi/EFI/ubuntu/BOOTX64.CSV");
    t.put("boot/efi/EFI/BOOT/fbx64.efi", b"x");
    t.put("boot/efi/EFI/BOOT/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    assert_eq!(code(&t, 5), Ok(()));
    // (b) MokManager in EFI/BOOT only: nothing to compare with.
    let t = cloud_cfg("cfg-mm-only");
    t.rm("boot/efi/EFI/ubuntu/mmx64.efi");
    refused(&t, "mm only in BOOT");
    // (c) The uuid in EFI/BOOT/grub.cfg is compared.
    let t = cloud_cfg("cfg-uuid");
    t.put(
        "boot/efi/EFI/BOOT/grub.cfg",
        esp_cfg("11111111-2222-3333-4444-555555555555", "/boot/grub"),
    );
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_prefix_uuid")));
    // The installer's files with a grub.cfg (no GRUB image): accepted.
    for img in [&UB24_SERVER, &UB24_DESKTOP] {
        let t = installer("cfg-inst", img);
        t.put("boot/efi/EFI/BOOT/grub.cfg", img.esp_grub_cfg);
        assert_eq!(code(&t, 5), Ok(()), "{}", img.name);
    }
}

/// Gate 2 fallback: with the
/// fallback loader and no GRUB image in `EFI/BOOT`, a `BOOTX64.CSV` or a
/// `BOOT.CSV` in any other directory than `EFI/ubuntu` and `EFI/BOOT` is
/// refused, by name only.
#[test]
fn review_fallback_loader_csv_elsewhere_is_refused() {
    let refused = |t: &Tree, what: &str| {
        assert_eq!(
            code(t, 5),
            Err((UNKNOWN, "esp_fallback_grub_without_cfg")),
            "{what}"
        );
    };
    for img in [&UB24_SERVER, &UB24_DESKTOP] {
        let name = img.name;
        for csv in ["BOOTX64.CSV", "bootx64.csv", "BOOT.CSV", "boot.csv"] {
            let t = installer("csv-other", img);
            t.put(&format!("boot/efi/EFI/other/{csv}"), b"x");
            refused(&t, csv);
            assert_eq!(
                esp_off(&t),
                Err((UNKNOWN, "esp_fallback_grub_without_cfg")),
                "{name} {csv} (off)"
            );
            // Without the fallback loader nothing follows it.
            t.rm("boot/efi/EFI/BOOT/fbx64.efi");
            assert_eq!(code(&t, 5), Ok(()), "{name} {csv} no fb");
        }
        // Its content is not read: an empty file, a directory.
        let t = installer("csv-empty", img);
        t.put("boot/efi/EFI/other/BOOTX64.CSV", b"");
        refused(&t, "empty csv");
        let t = installer("csv-dir", img);
        t.mkdir("boot/efi/EFI/other/BOOTX64.CSV");
        refused(&t, "csv directory");
        // With a grub.cfg in EFI/BOOT too.
        let t = installer("csv-cfg", img);
        t.put("boot/efi/EFI/BOOT/grub.cfg", img.esp_grub_cfg);
        t.put("boot/efi/EFI/other/BOOTX64.CSV", b"x");
        refused(&t, "csv with cfg");
        // Other names there are not looked at.
        let t = installer("csv-name", img);
        t.put("boot/efi/EFI/other/BOOTX64.CSV.bak", b"x");
        assert_eq!(code(&t, 5), Ok(()), "{name} other names");
    }
    // The cloud layout (a GRUB image, no fallback loader): not refused.
    let t = cloud("csv-cloud");
    t.put("boot/efi/EFI/other/BOOTX64.CSV", b"x");
    assert_eq!(code(&t, 5), Ok(()));
}

/// dracut installed after the apply: the rollback is refused before the
/// switch (gate 2 is the safety net of gate 1's refusal). Each trace and
/// each dracut package's file list; other lists change nothing.
#[test]
fn a_dracut_host_is_refused_at_rollback() {
    let t = form_a("dracut-none");
    t.put("var/lib/dpkg/info/initramfs-tools.list", "");
    t.put("var/lib/dpkg/info/dracutx.list", "");
    t.put("var/lib/dpkg/info/dracut-install.list", "");
    t.put("usr/lib/dracut/dracut.conf.d/50-snapd.conf", "x\n");
    t.mkdir("etc/dracut.conf.d");
    assert_eq!(code(&t, 5), Ok(()));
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
        assert_eq!(code(&t, 5), Err((UNKNOWN, "dracut")), "{tag}");
    }
    for (i, pkg) in ["dracut", "dracut-core:amd64", "dracut-network"]
        .iter()
        .enumerate()
    {
        let t = form_a(&format!("dracut-pkg{i}"));
        t.put(&format!("var/lib/dpkg/info/{pkg}.list"), "/.\n");
        assert_eq!(code(&t, 5), Err((UNKNOWN, "dracut")), "{pkg}");
    }
}

/// Form A as a Debian host: `ID=debian`, the ESP's `EFI/ubuntu` moved to
/// `EFI/debian`, and none of the values Debian's row does not measure
/// (no `LoaderInfo`, no environment block).
fn debian(tag: &str) -> Tree {
    let t = form_a(tag);
    t.put(
        "usr/lib/os-release",
        "NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\nID=debian\n",
    );
    t.rm(&format!(
        "sys/firmware/efi/efivars/{}",
        bootcfg::LOADER_INFO
    ));
    t.rm("boot/grub/grubenv");
    std::fs::rename(
        t.root.join("boot/efi/EFI/ubuntu"),
        t.root.join("boot/efi/EFI/debian"),
    )
    .unwrap();
    t
}

/// Gate 2 on Debian: the `ID` is exact; the ESP check looks at
/// `EFI/debian` only (`EFI/ubuntu` alone is refused); every value not
/// measured on a Debian image refuses by name, so a Debian host never
/// passes yet.
#[test]
fn debian_is_refused_by_name_until_measured() {
    let t = debian("deb");
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
    // Also with no /etc/grub.d at all, or an empty one.
    t.rm("etc/grub.d");
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
    t.mkdir("etc/grub.d");
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
    // The ID is compared exactly; ID_LIKE is not used.
    for id in ["ID=Debian\n", "ID=DEBIAN\n", "ID_LIKE=debian\n"] {
        t.put("usr/lib/os-release", id);
        assert_eq!(code(&t, 5), Err((UNKNOWN, "os")), "{id}");
    }
    t.put(
        "usr/lib/os-release",
        "ID=\"debian\"\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
    );
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
    // The environment block and LoaderInfo, when there.
    t.put("boot/grub/grubenv", grubenv("recordfail=1\n"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::GRUBENV_NOT_MEASURED)));
    t.put("boot/grub/grubenv", grubenv(""));
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::GRUBENV_NOT_MEASURED)));
    t.rm("boot/grub/grubenv");
    let li = format!("sys/firmware/efi/efivars/{}", bootcfg::LOADER_INFO);
    t.put(&li, loader_info("GRUB 2.12-1"));
    assert_eq!(
        code(&t, 5),
        Err((UNKNOWN, bootcfg::LOADER_INFO_NOT_MEASURED))
    );
    t.put(&li, loader_info("systemd-boot 252"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, "systemd_boot")));
}

/// os-release on gate 2, read as the security-update gate reads it:
/// Ubuntu passes on 24.04 only (the release its values were measured
/// on), quoted or not; Ubuntu 26.04, which that gate knows, is refused
/// by name; any other release, or a missing or repeated `VERSION_ID`, is
/// unknown `os`, as a missing or repeated `ID` is. Debian 12 and 13 are
/// still refused by their not-measured details.
#[test]
fn only_measured_releases_pass() {
    let t = form_a("release");
    assert_eq!(code(&t, 5), Ok(()));
    for ok in [
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=\"noble\"\n",
        "VERSION_ID='24.04'\nID=\"ubuntu\"\nVERSION_CODENAME=noble\n",
    ] {
        t.put("usr/lib/os-release", ok);
        assert_eq!(code(&t, 5), Ok(()), "{ok}");
    }
    for v in ["26.04", "\"26.04\""] {
        let os = format!("NAME=\"Ubuntu\"\nVERSION_ID={v}\nVERSION_CODENAME=resolute\nID=ubuntu\n");
        t.put("usr/lib/os-release", &os);
        assert_eq!(
            code(&t, 5),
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
        assert_eq!(code(&t, 5), Err((UNKNOWN, "os")), "{os}");
    }
    let d = debian("release-deb");
    for os in [
        "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
        "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
    ] {
        d.put("usr/lib/os-release", os);
        assert_eq!(
            code(&d, 5),
            Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)),
            "{os}"
        );
    }
    assert!(bootcfg::UNKNOWN_DETAILS.contains(&bootcfg::RELEASE_NOT_MEASURED));
}

/// The ESP on Debian: only `EFI/debian` is the distribution's directory
/// (any case, as vfat). `EFI/ubuntu` alone is refused; beside
/// `EFI/debian` it is one more directory, read like any other.
#[test]
fn debian_esp_looks_at_its_own_directory_only() {
    // Only EFI/ubuntu: refused, though its grub.cfg is right.
    let t = form_a("deb-esp-ub");
    t.put(
        "usr/lib/os-release",
        "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
    );
    t.rm(&format!(
        "sys/firmware/efi/efivars/{}",
        bootcfg::LOADER_INFO
    ));
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::ESP_DISTRO_CFG_MISSING)));
    // EFI/debian without a grub.cfg: the same.
    t.put("boot/efi/EFI/debian/shimx64.efi", "x");
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::ESP_DISTRO_CFG_MISSING)));
    // With it, the ESP passes (and gate 2 stops later, by name).
    t.put("boot/efi/EFI/debian/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    t.put("boot/efi/EFI/debian/BOOTX64.CSV", "x");
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::GRUBENV_NOT_MEASURED)));
    // EFI/ubuntu is now another directory: its grub.cfg is checked like
    // any other, and a GRUB image there needs one.
    t.put(
        "boot/efi/EFI/ubuntu/grub.cfg",
        esp_cfg(UUID, "/other/boot/grub"),
    );
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_prefix_path")));
    t.rm("boot/efi/EFI/ubuntu/grub.cfg");
    t.put("boot/efi/EFI/ubuntu/grubx64.efi", GRUB_IMAGE);
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_grub_cfg_missing")));
    t.rm("boot/efi/EFI/ubuntu");
    // EFI/BOOT's loader is compared with EFI/debian's shim, not
    // EFI/ubuntu's.
    t.put("boot/efi/EFI/ubuntu/shimx64.efi", "x");
    t.put("boot/efi/EFI/debian/shimx64.efi", "y");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_fallback_grub_without_cfg")));
    t.rm("boot/efi/EFI/ubuntu");
    // Its CSV is the one the fallback loader's layout needs.
    t.put("boot/efi/EFI/debian/shimx64.efi", "x");
    t.rm("boot/efi/EFI/debian/BOOTX64.CSV");
    t.put("boot/efi/EFI/ubuntu/BOOTX64.CSV", "x");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_fallback_grub_without_cfg")));
    drop(t);
    // The directory's name in another case (vfat ignores case).
    let t = debian("deb-esp-case");
    t.rm("boot/efi/EFI/BOOT");
    std::fs::rename(
        t.root.join("boot/efi/EFI/debian"),
        t.root.join("boot/efi/EFI/DEBIAN"),
    )
    .unwrap();
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
}

/// An `EFI/BOOT` with GRUB but no `grub.cfg` (Ubuntu's cloud layout) is
/// not accepted on Debian until measured on an image, whatever
/// [`ACCEPT_FALLBACK_GRUB_WITHOUT_CFG`] says; with its own `grub.cfg` it
/// is read as on Ubuntu.
#[test]
fn debian_fallback_grub_without_cfg_is_not_measured() {
    let t = debian("deb-fb");
    t.put("boot/efi/EFI/debian/grubx64.efi", GRUB_IMAGE);
    t.put("boot/efi/EFI/BOOT/grubx64.efi", GRUB_IMAGE);
    assert_eq!(
        code(&t, 5),
        Err((UNKNOWN, bootcfg::ESP_FALLBACK_GRUB_NOT_MEASURED))
    );
    let g = t.gate();
    for accept in [true, false] {
        assert_eq!(
            read_esp(&g.root, g.owner, g.esp_fs_type, &bootcfg::DEBIAN, accept)
                .map(|_| ())
                .map_err(|f| f.detail),
            Err(bootcfg::ESP_FALLBACK_GRUB_NOT_MEASURED)
        );
    }
    t.put("boot/efi/EFI/BOOT/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    assert_eq!(code(&t, 5), Err((UNKNOWN, bootcfg::GRUB_D_NOT_MEASURED)));
}

/// Ubuntu is unchanged: an extra `EFI/debian` is one more directory, read
/// like any other; `EFI/BOOT` is still compared with `EFI/ubuntu`.
#[test]
fn ubuntu_with_an_extra_debian_directory() {
    let t = form_a("ub-extra-deb");
    t.put("boot/efi/EFI/debian/grub.cfg", esp_cfg(UUID, "/boot/grub"));
    t.put("boot/efi/EFI/debian/shimx64.efi", "y");
    assert_eq!(code(&t, 5), Ok(()));
    t.put(
        "boot/efi/EFI/debian/grub.cfg",
        esp_cfg(UUID, "/other/boot/grub"),
    );
    assert_eq!(code(&t, 5), Err((UNKNOWN, "grub_prefix_path")));
    t.rm("boot/efi/EFI/debian/grub.cfg");
    t.put("boot/efi/EFI/debian/grubx64.efi", GRUB_IMAGE);
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_grub_cfg_missing")));
    t.rm("boot/efi/EFI/debian/grubx64.efi");
    // A CSV there counts as another directory's for the fallback loader.
    t.put("boot/efi/EFI/BOOT/fbx64.efi", "x");
    assert_eq!(code(&t, 5), Ok(()));
    t.put("boot/efi/EFI/debian/BOOTX64.CSV", "x");
    assert_eq!(code(&t, 5), Err((UNKNOWN, "esp_fallback_grub_without_cfg")));
}

/// The table: exact IDs, the ESP directories, Ubuntu's measured values,
/// and nothing of Ubuntu's in Debian's row.
#[test]
fn the_distro_table() {
    use pezate_rollback_host::bootcfg::{distro, DEBIAN, DISTROS, UBUNTU};
    assert_eq!(DISTROS, [UBUNTU, DEBIAN]);
    assert_eq!(distro("ubuntu").map(|d| d.esp_dir), Some("ubuntu"));
    assert_eq!(distro("debian").map(|d| d.esp_dir), Some("debian"));
    for id in ["Debian", "UBUNTU", "", "debian ", "linuxmint", "raspbian"] {
        assert_eq!(distro(id), None, "{id}");
    }
    assert_eq!(UBUNTU.grub_d_names, Some(bootcfg::GRUB_D_NAMES));
    assert_eq!(UBUNTU.grubenv_keys, Some(bootcfg::GRUBENV_KEYS));
    assert_eq!(UBUNTU.loader_info_grub, Some(bootcfg::LOADER_INFO_GRUB));
    const { assert!(UBUNTU.fallback_grub_measured && UBUNTU.stock_40_custom) };
    const { assert!(!UBUNTU.esp_dir_cfg_required) };
    assert_eq!(DEBIAN.grub_d_names, None);
    assert_eq!(DEBIAN.grubenv_keys, None);
    assert_eq!(DEBIAN.loader_info_grub, None);
    assert!(DEBIAN.known_grub_d_scripts.is_empty());
    const { assert!(!DEBIAN.fallback_grub_measured && !DEBIAN.stock_40_custom) };
    const { assert!(DEBIAN.esp_dir_cfg_required) };
    for d in [
        bootcfg::GRUB_D_NOT_MEASURED,
        bootcfg::GRUB_D_CUSTOM_NOT_MEASURED,
        bootcfg::GRUBENV_NOT_MEASURED,
        bootcfg::LOADER_INFO_NOT_MEASURED,
        bootcfg::ESP_DISTRO_CFG_MISSING,
        bootcfg::ESP_FALLBACK_GRUB_NOT_MEASURED,
    ] {
        assert!(bootcfg::UNKNOWN_DETAILS.contains(&d), "{d}");
    }
}

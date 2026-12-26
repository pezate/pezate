// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::bootcfg_images::*;

fn pinned(d: &'static str) -> Finding {
    Finding::pinned(d)
}

fn unknown(d: &'static str) -> Finding {
    Finding::unknown(d)
}

#[test]
fn details_are_listed_and_distinct() {
    for list in [PINNED_DETAILS, UNKNOWN_DETAILS, ROOT_NOT_DEFAULT_DETAILS] {
        let set: std::collections::BTreeSet<_> = list.iter().collect();
        assert_eq!(set.len(), list.len());
    }
}

#[test]
fn the_pin_rule() {
    for pin in [
        "subvol=@",
        "subvol=/@",
        "subvolid=256",
        "subvol=",
        "subvol=/",
        "compress=zstd,subvol=@",
        "subvol=@,compress=zstd",
        "subvolid=5",
    ] {
        assert!(options_pin(pin), "{pin}");
    }
    // Anywhere in the value, also after a space in a quoted value (L-a).
    for pin in ["compress=zstd, subvol=/", "nosubvol", "x=subvolid"] {
        assert!(options_pin(pin), "{pin}");
    }
    for free in [
        "",
        "defaults",
        "compress=zstd:1,noatime",
        "ssd,space_cache=v2",
    ] {
        assert!(!options_pin(free), "{free}");
    }
}

// --- /proc/cmdline ---------------------------------------------------------

/// The h09 VM's command line (Ubuntu 24.04 with `@`).
const H09_CMDLINE: &str = "BOOT_IMAGE=/@/boot/vmlinuz-6.8.0-31-generic root=UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f ro rootflags=subvol=@ quiet splash vt.handoff=7\n";

#[test]
fn cmdline_accepted() {
    for ok in [
        "BOOT_IMAGE=/boot/vmlinuz-6.8.0-31-generic root=UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f ro quiet splash vt.handoff=7\n",
        "BOOT_IMAGE=/boot/vmlinuz root=/dev/vda2 ro rootflags=compress=zstd",
        "BOOT_IMAGE=/boot/vmlinuz ro rootflags=\"compress=zstd,noatime\"",
        "BOOT_IMAGE=/boot/vmlinuz   ro  \"quiet\"",
    ] {
        assert_eq!(check_cmdline(ok.as_bytes()), Ok(()), "{ok}");
    }
}

#[test]
fn cmdline_pins() {
    assert_eq!(
        check_cmdline(H09_CMDLINE.as_bytes()),
        Err(pinned("cmdline"))
    );
    for pin in [
        "BOOT_IMAGE=/boot/vmlinuz rootflags=subvol=/@",
        "BOOT_IMAGE=/boot/vmlinuz rootflags=subvolid=256",
        "BOOT_IMAGE=/boot/vmlinuz rootflags=compress=zstd rootflags=subvol=@",
        "BOOT_IMAGE=/boot/vmlinuz rootflags=\"subvol=@,compress=zstd\"",
        "BOOT_IMAGE=/boot/vmlinuz \"rootflags=subvol=@\"",
        "BOOT_IMAGE=/boot/vmlinuz rootflags=subvol=",
        "BOOT_IMAGE=/boot/vmlinuz rootflags=",
    ] {
        let want = if pin.ends_with("rootflags=") {
            Ok(())
        } else {
            Err(pinned("cmdline"))
        };
        assert_eq!(check_cmdline(pin.as_bytes()), want, "{pin}");
    }
}

/// Booted by PARTUUID (GRUB_FORCE_PARTUUID) is unknown force_partuuid;
/// root=UUID= and a device path pass, and so do the fixtures.
#[test]
fn cmdline_booting_by_partuuid_is_force_partuuid() {
    for line in [
        "BOOT_IMAGE=/boot/vmlinuz root=PARTUUID=00000000-0000-0000-0000-000000000000 ro\n",
        "BOOT_IMAGE=/boot/vmlinuz \"root=PARTUUID=0000\" ro",
        "BOOT_IMAGE=/boot/vmlinuz root=UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f root=PARTUUID=0000",
        "BOOT_IMAGE=/boot/vmlinuz root=PARTUUID=0000 root=UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f",
    ] {
        assert_eq!(
            check_cmdline(line.as_bytes()),
            Err(unknown("force_partuuid")),
            "{line:?}"
        );
    }
    for line in [
        "BOOT_IMAGE=/boot/vmlinuz root=UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f ro\n",
        "BOOT_IMAGE=/boot/vmlinuz root=/dev/vda2 ro",
        // Not the root= argument.
        "BOOT_IMAGE=/boot/vmlinuz root=UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f resume=PARTUUID=0000",
        "BOOT_IMAGE=/boot/vmlinuz root=UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f x.root=PARTUUID=0000",
    ] {
        assert_eq!(check_cmdline(line.as_bytes()), Ok(()), "{line:?}");
    }
    // A pin on the same line wins, as in check_grub_cfg.
    assert_eq!(
        check_cmdline(b"BOOT_IMAGE=/boot/vmlinuz root=PARTUUID=0000 rootflags=subvol=@"),
        Err(pinned("cmdline"))
    );
}

#[test]
fn cmdline_refused() {
    let bad = Err(unknown("cmdline_unparsable"));
    for (line, want) in [
        ("BOOT_IMAGE=/boot/vmlinuz rootflags=\"subvol=@", bad),
        ("BOOT_IMAGE=/boot/vmlinuz rootflags=a\"b\"", bad),
        ("BOOT_IMAGE=/boot/vmlinuz\nrootflags=subvol=@", bad),
        ("BOOT_IMAGE=/boot/vmlinuz\x01", bad),
        ("BOOT_IMAGE=/boot/vmlinuz\tro", bad),
        ("root=/dev/vda2 ro", Err(unknown("not_grub"))),
        (
            "initrd=\\initrd.img root=/dev/vda2",
            Err(unknown("not_grub")),
        ),
        ("", Err(unknown("not_grub"))),
    ] {
        assert_eq!(check_cmdline(line.as_bytes()), want, "{line:?}");
    }
    assert_eq!(check_cmdline(&[0xff, 0xfe]), bad);
    let long = format!("BOOT_IMAGE=/v {}", "a".repeat(MAX_CMDLINE));
    assert_eq!(check_cmdline(long.as_bytes()), bad);
}

// --- fstab -----------------------------------------------------------------

/// The h09 VM's fstab (`@` and `@home`).
const H09_FSTAB: &str = "# /etc/fstab: static file system information.\n\
UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f /               btrfs   defaults,subvol=@ 0       1\n\
UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f /home           btrfs   defaults,subvol=@home 0       2\n\
UUID=ABCD-1234  /boot/efi       vfat    umask=0077      0       1\n\
/swap.img\tnone\tswap\tsw\t0\t0\n";

#[test]
fn fstab() {
    assert_eq!(check_fstab(H09_FSTAB.as_bytes()), Err(pinned("fstab")));
    let top = "UUID=0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f / btrfs defaults 0 1\n\
               UUID=ABCD-1234 /boot/efi vfat umask=0077 0 1\n";
    assert_eq!(check_fstab(top.as_bytes()), Ok(()));
    for (text, want) in [
        ("/dev/vda2 / btrfs subvolid=256 0 1\n", Err(pinned("fstab"))),
        (
            "/dev/vda2 / btrfs compress=zstd,subvol=/@\n",
            Err(pinned("fstab")),
        ),
        (
            "/dev/vda2 / ext4 defaults 0 1\n",
            Err(unknown("fstab_root")),
        ),
        (
            "/dev/vda2 /home btrfs defaults 0 1\n",
            Err(unknown("fstab_root")),
        ),
        (
            "/dev/vda2 / btrfs defaults 0 1\n/dev/vda3 / btrfs defaults 0 1\n",
            Err(unknown("fstab_root")),
        ),
        ("/dev/vda2 / btrfs\n", Err(unknown("fstab_root"))),
        (
            "/dev/vda2 / btrfs defaults 0 1 x\n",
            Err(unknown("fstab_root")),
        ),
        (
            "/dev/vda2 /\\04 btrfs defaults\n",
            Err(unknown("fstab_root")),
        ),
        // An escaped mount point that is not `/`.
        (
            "/dev/vda2 /a\\040b btrfs subvol=@x\n/dev/vda3 / btrfs defaults\n",
            Ok(()),
        ),
        // Comments and indented comments.
        ("  # / btrfs subvol=@\n/dev/vda2 / btrfs defaults\n", Ok(())),
    ] {
        assert_eq!(check_fstab(text.as_bytes()), want, "{text:?}");
    }
    assert_eq!(check_fstab(&[0xff]), Err(unknown("fstab_unreadable")));
    let big = "#".repeat(MAX_FSTAB + 1);
    assert_eq!(
        check_fstab(big.as_bytes()),
        Err(unknown("fstab_unreadable"))
    );
}

// --- /etc/default/grub -----------------------------------------------------

#[test]
fn default_grub() {
    let stock = "GRUB_DEFAULT=0\nGRUB_TIMEOUT_STYLE=hidden\nGRUB_TIMEOUT=0\n\
                 GRUB_DISTRIBUTOR=`( . /etc/os-release; echo ${NAME:-Ubuntu} ) 2>/dev/null || echo Ubuntu`\n\
                 GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"\nGRUB_CMDLINE_LINUX=\"\"\n\
                 # Uncomment to disable graphical terminal\n";
    assert_eq!(check_default_grub(stock.as_bytes()), Ok(()));
    for pin in [
        // A comment line, and a `#` line inside a quoted value (L-b).
        "# GRUB_CMDLINE_LINUX=\"rootflags=subvol=@\"\n",
        "GRUB_CMDLINE_LINUX=\"ro \\\n# rootflags=subvol=/\"\n",
        "GRUB_CMDLINE_LINUX=\"rootflags=subvol=@\"\n",
        "GRUB_CMDLINE_LINUX_DEFAULT=\"$GRUB_CMDLINE_LINUX_DEFAULT rootflags=subvolid=256\"\n",
        "  export X=subvol\n",
    ] {
        assert_eq!(
            check_default_grub(pin.as_bytes()),
            Err(pinned("default_grub")),
            "{pin}"
        );
    }
    assert_eq!(
        check_default_grub(&[0xc3]),
        Err(unknown("default_grub_unreadable"))
    );
}

// --- grub.cfg --------------------------------------------------------------

/// A hand-written `grub.cfg` with `/` at the top level: only the shapes
/// the check reads (an environment load, `vt_handoff` assignments, a
/// menu entry and a submenu with `search`, `linux` and `initrd`, and the
/// custom include). The UUID and the kernel version are made up.
const UBUNTU_TOP: &str = r#"# Hand-written test stand-in.
set default=0
if [ -s $prefix/grubenv ]; then
  load_env
fi
if [ "${quiet_boot}" = "1" ]; then
	set vt_handoff=vt.handoff=7
else
	set vt_handoff=
fi
menuentry 'Test Linux' --class test $menuentry_id_option 'test-simple' {
	insmod btrfs
	search --no-floppy --fs-uuid --set=root 5e1f0a00-1111-4222-8333-444455556666
	linux	/boot/vmlinuz-9.9.1-test root=UUID=5e1f0a00-1111-4222-8333-444455556666 ro  quiet $vt_handoff
	initrd	/boot/initrd.img-9.9.1-test
}
submenu 'More options' $menuentry_id_option 'test-more' {
	menuentry 'Test Linux 9.9.1-test, safe mode' --class test {
		linux	/boot/vmlinuz-9.9.1-test root=UUID=5e1f0a00-1111-4222-8333-444455556666 ro recovery nomodeset
		initrd	/boot/initrd.img-9.9.1-test
	}
}
source ${config_directory}/custom.cfg
"#;

#[test]
fn grub_cfg_top_level_is_accepted() {
    assert_eq!(check_grub_cfg(UBUNTU_TOP.as_bytes()), Ok(2));
    // linuxefi and ${vt_handoff}.
    let efi = "linuxefi /boot/vmlinuz ro ${vt_handoff}\ninitrdefi /boot/initrd.img\n";
    assert_eq!(check_grub_cfg(efi.as_bytes()), Ok(1));
    // rootflags without subvol.
    let flags = "linux /boot/vmlinuz ro rootflags=compress=zstd\n";
    assert_eq!(check_grub_cfg(flags.as_bytes()), Ok(1));
}

#[test]
fn grub_cfg_h09_pins() {
    // The h09 VM: `@` with GRUB's own `rootflags=subvol=@`.
    let h09 = UBUNTU_TOP
        .replace("/boot/vmlinuz", "/@/boot/vmlinuz")
        .replace("/boot/initrd", "/@/boot/initrd")
        .replace(" ro ", " ro rootflags=subvol=@ ");
    assert_eq!(check_grub_cfg(h09.as_bytes()), Err(pinned("grub_cfg")));
    // Only the recovery entry pins: still pinned.
    let rec = UBUNTU_TOP.replace(" ro recovery", " ro rootflags=subvolid=256 recovery");
    assert_eq!(check_grub_cfg(rec.as_bytes()), Err(pinned("grub_cfg")));
    // After `;` and in a one-line entry.
    for line in [
        "if true; then linux /boot/vmlinuz rootflags=subvol=@; fi\n",
        "menuentry x { linux /boot/vmlinuz rootflags=subvol=/@ }\n",
        "linux /boot/vmlinuz ro\nlinux /boot/vmlinuz rootflags=subvol=\n",
    ] {
        assert_eq!(
            check_grub_cfg(line.as_bytes()),
            Err(pinned("grub_cfg")),
            "{line}"
        );
    }
}

#[test]
fn grub_cfg_refused() {
    for (text, d) in [
        ("linux /boot/vmlinuz ro $extra\n", "grub_cfg_variable"),
        (
            "linux /boot/vmlinuz ro ${kernelopts}\n",
            "grub_cfg_variable",
        ),
        ("linux $kernel ro\n", "grub_cfg_variable"),
        (
            "linux /boot/vmlinuz ro\ninitrd $initrd\n",
            "grub_cfg_variable",
        ),
        (
            "set vt_handoff=rootflags=subvol=@\nlinux /boot/vmlinuz $vt_handoff\n",
            "grub_cfg_variable",
        ),
        (
            "vt_handoff=vt.handoff=x\nlinux /boot/vmlinuz $vt_handoff\n",
            "grub_cfg_variable",
        ),
        (
            "set vt_handoff=vt.handoff=7 x\nlinux /boot/vmlinuz\n",
            "grub_cfg_variable",
        ),
        ("linux16 /boot/vmlinuz ro\n", "grub_cfg_unknown_command"),
        ("linuxefi\n", "grub_cfg_unknown_command"),
        (
            "linux /boot/vmlinuz 'rootflags=subvol=@'\n",
            "grub_cfg_quoting",
        ),
        ("linux /boot/vmlinuz \"x\"\n", "grub_cfg_quoting"),
        ("insmod blscfg\nblscfg\n", "blscfg"),
        (
            "source /boot/grub/other.cfg\nlinux /boot/vmlinuz\n",
            "grub_cfg_include",
        ),
        ("configfile /x.cfg\n", "grub_cfg_include"),
        (". /x.cfg\n", "grub_cfg_include"),
        ("extract_entries_source /x\n", "grub_cfg_include"),
        ("menuentry x {\n}\n", "grub_cfg_no_linux"),
        ("", "grub_cfg_no_linux"),
    ] {
        assert_eq!(check_grub_cfg(text.as_bytes()), Err(unknown(d)), "{text}");
    }
    assert_eq!(
        check_grub_cfg(&[0xff, b'\n']),
        Err(unknown("grub_cfg_unreadable"))
    );
    let big = "#".repeat(MAX_GRUB_CFG + 1);
    assert_eq!(
        check_grub_cfg(big.as_bytes()),
        Err(unknown("grub_cfg_too_large"))
    );
}

// --- the ESP grub.cfg ------------------------------------------------------

const UUID: &str = "0b6c3e44-7f22-4a8e-9d1f-1c2b3a4d5e6f";

#[test]
fn esp_grub_cfg_accepted() {
    for text in [
        format!("search.fs_uuid {UUID} root hd0,gpt2 \nset prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg\n"),
        format!("search.fs_uuid {UUID} root\nset prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg"),
        format!("# a comment\n\nsearch.fs_uuid {UUID} root hd0,gpt2\n\tset prefix=($root)'/@/boot/grub'\nconfigfile $prefix/grub.cfg\n"),
    ] {
        let got = parse_esp_grub_cfg(text.as_bytes()).unwrap();
        assert_eq!(got.uuid, UUID);
        assert!(got.prefix.ends_with("/boot/grub"));
    }
    assert_eq!(expected_prefix("/"), "/boot/grub");
    assert_eq!(expected_prefix("/@"), "/@/boot/grub");
    assert_eq!(
        expected_prefix("/@/.snapshots/3/snapshot"),
        "/@/.snapshots/3/snapshot/boot/grub"
    );
}

#[test]
fn esp_grub_cfg_refused() {
    let good_search = format!("search.fs_uuid {UUID} root hd0,gpt2");
    let set = "set prefix=($root)'/boot/grub'";
    let conf = "configfile $prefix/grub.cfg";
    for text in [
        format!("{good_search}\n{set}\n"),
        format!("{good_search}\n{set}\n{conf}\nlinux /x\n"),
        format!(
            "search.fs_uuid {} root\n{set}\n{conf}\n",
            UUID.to_uppercase()
        ),
        format!("search.fs_uuid ABCD-1234 root\n{set}\n{conf}\n"),
        format!("search.fs_uuid {UUID} other\n{set}\n{conf}\n"),
        format!("search.fs_uuid {UUID} root a b\n{set}\n{conf}\n"),
        format!("search --fs-uuid {UUID} root\n{set}\n{conf}\n"),
        format!("{good_search}\nset prefix=($root)/boot/grub\n{conf}\n"),
        format!("{good_search}\nset prefix=($root)'boot/grub'\n{conf}\n"),
        format!("{good_search}\nset prefix=($root)'/$x/boot/grub'\n{conf}\n"),
        format!("{good_search}\nset prefix=(hd0,gpt2)'/boot/grub'\n{conf}\n"),
        format!("{good_search}\n{set}\nconfigfile /boot/grub/grub.cfg\n"),
        format!("{good_search}\n{set}\nsource $prefix/grub.cfg\n"),
    ] {
        assert_eq!(
            parse_esp_grub_cfg(text.as_bytes()),
            Err(unknown("grub_prefix")),
            "{text}"
        );
    }
    assert_eq!(parse_esp_grub_cfg(&[0xff]), Err(unknown("grub_prefix")));
}

// --- grubenv ---------------------------------------------------------------

fn grubenv(lines: &str) -> Vec<u8> {
    let mut v = format!("{GRUBENV_HEADER}{lines}").into_bytes();
    v.resize(GRUBENV_SIZE, b'#');
    v
}

#[test]
fn grubenv_with_grub_2_12_warning_line() {
    // The stock Ubuntu 24.04 server install: header, the grub-editenv
    // warning, then `#` to the end (captured in a VM).
    assert_eq!(check_grubenv(&UBUNTU, &grubenv(GRUBENV_WARNING)), Ok(()));
    assert_eq!(
        check_grubenv(
            &UBUNTU,
            &grubenv(&format!("{GRUBENV_WARNING}recordfail=1\n"))
        ),
        Ok(())
    );
    assert_eq!(
        check_grubenv(
            &UBUNTU,
            &grubenv(&format!("{GRUBENV_WARNING}saved_entry=subvol\n"))
        ),
        Err(pinned("grubenv"))
    );
    // Only that exact line, only right after the header, only once.
    for bad in [
        "# WARNING: Do not edit this file by tools other than grub-editenv!!\n",
        "# warning: do not edit this file by tools other than grub-editenv!!!\n",
        "# another comment\n",
        "recordfail=1\n# WARNING: Do not edit this file by tools other than grub-editenv!!!\n",
    ] {
        assert_eq!(
            check_grubenv(&UBUNTU, &grubenv(bad)),
            Err(unknown("grubenv")),
            "{bad}"
        );
    }
    assert_eq!(
        check_grubenv(
            &UBUNTU,
            &grubenv(&format!("{GRUBENV_WARNING}{GRUBENV_WARNING}"))
        ),
        Err(unknown("grubenv"))
    );
}

#[test]
fn grubenv_checks() {
    assert_eq!(check_grubenv(&UBUNTU, &grubenv("")), Ok(()));
    assert_eq!(
        check_grubenv(
            &UBUNTU,
            &grubenv("recordfail=1\nsaved_entry=gnulinux-simple\nnext_entry=\n")
        ),
        Ok(())
    );
    assert_eq!(
        check_grubenv(&UBUNTU, &grubenv("saved_entry=subvol\n")),
        Err(pinned("grubenv"))
    );
    for bad in [
        grubenv("kernelopts=root=/dev/vda2 rootflags=subvol=@\n"),
        grubenv("vt_handoff=vt.handoff=7\n"),
        grubenv("recordfail\n"),
        grubenv("recordfail=1"),
        // A key twice, even the same value or recordfail.
        grubenv("saved_entry=a\nsaved_entry=b\n"),
        grubenv("saved_entry=a\nnext_entry=\nsaved_entry=a\n"),
        grubenv("recordfail=1\nrecordfail=0\n"),
        // A backslash, which could carry the next line into the value.
        grubenv("saved_entry=a\\\nrecordfail=1\n"),
        grubenv("saved_entry=a\\b\n"),
        grubenv("saved_entry=a\rb\n"),
        b"# GRUB Environment Block\nrecordfail=1\n".to_vec(),
        {
            let mut v = grubenv("");
            v[0] = b'!';
            v
        },
        {
            let mut v = grubenv("recordfail=1\n");
            v.push(b'#');
            v
        },
        {
            let mut v = grubenv("recordfail=1\n");
            v[GRUBENV_SIZE - 1] = b'x';
            v
        },
    ] {
        assert_eq!(check_grubenv(&UBUNTU, &bad), Err(unknown("grubenv")));
    }
}

// --- os-release, mounts, subvolumes ---------------------------------------

/// os-release as the security-update gate reads it: `ID`, `VERSION_ID`
/// and `VERSION_CODENAME`, each once, plain or in one pair of quotes.
#[test]
fn os_release() {
    let u = "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n\
             VERSION_CODENAME=noble\nID=ubuntu\nID_LIKE=debian\n";
    assert_eq!(distro_of_os_release(u.as_bytes()), Ok(&UBUNTU));
    let d = "ID=\"debian\"\nVERSION_ID='12'\nVERSION_CODENAME=bookworm\n";
    assert_eq!(distro_of_os_release(d.as_bytes()), Ok(&DEBIAN));
    for bad in [
        &b"ID='fedora'\nVERSION_ID=40\nVERSION_CODENAME=x\n"[..],
        b"ID_LIKE=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        b"ID=ubuntu\nID=debian\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        b"ID=\"ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        &[0xff],
    ] {
        assert_eq!(distro_of_os_release(bad), Err(unknown("os")));
    }
    let mut big = U24.as_bytes().to_vec();
    big.resize(MAX_OS_RELEASE + 1, b'\n');
    assert_eq!(distro_of_os_release(&big), Err(unknown("os")));
}

const TOP: &str = "29 1 0:26 / / rw,relatime shared:1 - btrfs /dev/vda2 rw,relatime,ssd,space_cache=v2,subvolid=5,subvol=/\n";
const H09_ROOT: &str = "29 1 0:26 /@ / rw,relatime shared:1 - btrfs /dev/vda2 rw,relatime,ssd,space_cache=v2,subvolid=256,subvol=/@\n";
const ESP: &str =
    "40 29 252:1 / /boot/efi rw,relatime shared:30 - vfat /dev/vda1 rw,fmask=0077,dmask=0077\n";
const PROC: &str = "23 29 0:21 / /proc rw,nosuid shared:12 - proc proc rw\n";

#[test]
fn boot_mounts() {
    let m = parse_boot_mounts(format!("{PROC}{TOP}{ESP}").as_bytes()).unwrap();
    assert_eq!(m.root.id(), 5);
    assert_eq!(m.root.path(), "/");
    assert_eq!(m.root_source, "/dev/vda2");
    assert!(!m.boot_mounted);
    assert!(!m.other_boot_mount);
    assert_eq!(m.esp_types, vec!["vfat".to_string()]);
    // An automounted ESP before and after it is reached.
    let auto = "41 29 0:50 / /boot/efi rw,relatime shared:31 - autofs systemd-1 rw,fd=1\n";
    let m = parse_boot_mounts(format!("{TOP}{auto}{ESP}").as_bytes()).unwrap();
    assert_eq!(m.esp_types, vec!["autofs".to_string(), "vfat".to_string()]);
    // A separate /boot.
    let boot = "42 29 252:3 / /boot rw - ext4 /dev/vda3 rw\n";
    assert!(
        parse_boot_mounts(format!("{TOP}{boot}").as_bytes())
            .unwrap()
            .boot_mounted
    );
    // h09.
    let m = parse_boot_mounts(H09_ROOT.as_bytes()).unwrap();
    assert_eq!((m.root.id(), m.root.path()), (256, "/@"));
    assert!(m.esp_types.is_empty());
    // Two root lines with different sources; no root; not btrfs.
    let other = TOP.replace("/dev/vda2", "/dev/vdb2");
    for bad in [
        format!("{TOP}{other}"),
        PROC.to_string(),
        "29 1 8:2 / / rw - ext4 /dev/vda2 rw\n".to_string(),
        format!("{TOP}{ESP}").trim_end().to_string(),
    ] {
        assert_eq!(
            parse_boot_mounts(bad.as_bytes()),
            Err(unknown("mountinfo")),
            "{bad}"
        );
    }
}

fn root(id: u64, path: &str) -> RootSubvolume {
    RootSubvolume::new(id, path).unwrap()
}

#[test]
fn subvolumes() {
    // Form A: `/` the top level, the default 5.
    assert_eq!(check_subvolumes(&root(5, "/"), 5), Ok(()));
    // Form B (h09): `@` mounted, the default still the top level.
    assert_eq!(
        check_subvolumes(&root(256, "/@"), 5),
        Err(Finding::root_not_default("id"))
    );
    // `/` the top level, the default set elsewhere.
    assert_eq!(
        check_subvolumes(&root(5, "/"), 262),
        Err(Finding::root_not_default("id"))
    );
    // Form A after one rollback: the snapshot is both mounted and default.
    assert_eq!(
        check_subvolumes(&root(262, "/@/.snapshots/3/snapshot"), 262),
        Err(pinned("next_update_pins"))
    );
    // Form C: `@` set as default and mounted without a pin.
    assert_eq!(
        check_subvolumes(&root(256, "/@"), 256),
        Err(pinned("next_update_pins"))
    );
}

#[test]
fn source_devices() {
    assert_eq!(
        source_device("/dev/vda2"),
        Some(SourceDevice::Block("vda2".into()))
    );
    assert_eq!(
        source_device("/dev/nvme0n1p2"),
        Some(SourceDevice::Block("nvme0n1p2".into()))
    );
    assert_eq!(
        source_device("/dev/mapper/ubuntu--vg-root"),
        Some(SourceDevice::Mapper("ubuntu--vg-root".into()))
    );
    for bad in [
        "/dev/disk/by-uuid/x",
        "/dev/",
        "vda2",
        "/dev/..",
        "/dev/mapper/",
        "UUID=x",
    ] {
        assert_eq!(source_device(bad), None, "{bad}");
    }
}

// --- LoaderInfo ------------------------------------------------------------

fn efivar(value: &str) -> Vec<u8> {
    let mut v = vec![0x06, 0, 0, 0];
    for u in value.encode_utf16().chain([0]) {
        v.extend_from_slice(&u.to_le_bytes());
    }
    v
}

#[test]
fn loader_info() {
    // A test VM's value, byte for byte: attributes 0x06, then
    // "GRUB 2.12-1ubuntu7.3" in UTF-16LE and a NUL, 46 bytes.
    let h11: [u8; 46] = [
        0x06, 0x00, 0x00, 0x00, b'G', 0, b'R', 0, b'U', 0, b'B', 0, b' ', 0, b'2', 0, b'.', 0,
        b'1', 0, b'2', 0, b'-', 0, b'1', 0, b'u', 0, b'b', 0, b'u', 0, b'n', 0, b't', 0, b'u', 0,
        b'7', 0, b'.', 0, b'3', 0, 0, 0,
    ];
    assert_eq!(h11.to_vec(), efivar("GRUB 2.12-1ubuntu7.3"));
    assert_eq!(check_loader_info(&UBUNTU, &h11), Ok(()));
    assert_eq!(check_loader_info(&UBUNTU, &efivar("GRUB 2.12")), Ok(()));
    assert_eq!(
        check_loader_info(&UBUNTU, &efivar(&format!("GRUB {}", "x".repeat(122)))),
        Ok(())
    );
    // The attributes are not looked at.
    let mut nv = h11;
    nv[0] = 0x07;
    assert_eq!(check_loader_info(&UBUNTU, &nv), Ok(()));
    assert_eq!(
        check_loader_info(&UBUNTU, &efivar("systemd-boot 255.4-1ubuntu8")),
        Err(unknown("systemd_boot"))
    );
    let bad = Err(unknown("efivars_unreadable"));
    for raw in [
        efivar("rEFInd 0.14"),
        efivar(""),
        efivar(" GRUB"),
        efivar("GRUB"),
        efivar("GRUB2"),
        efivar("systemd-boot"),
        efivar(&format!("GRUB {}", "x".repeat(200))),
        // A header only, or shorter.
        vec![6, 0, 0, 0],
        vec![6, 0],
        Vec::new(),
        // An odd length.
        {
            let mut v = efivar("GRUB 2.12");
            v.push(0);
            v
        },
        // No final NUL.
        {
            let mut v = efivar("GRUB 2.12");
            v.truncate(v.len() - 2);
            v
        },
        // A NUL or another control character inside.
        efivar("GRUB\u{0}x"),
        efivar("GRUB 2.12\n"),
        efivar("GRUB \u{1b}[0m"),
        // Case matters.
        efivar("grub 2.12"),
        // 127 characters are fine, 128 are not.
        efivar(&format!("GRUB {}", "x".repeat(123))),
        // A lone surrogate.
        {
            let mut v = vec![6, 0, 0, 0];
            for u in [0x47u16, 0xd800, 0] {
                v.extend_from_slice(&u.to_le_bytes());
            }
            v
        },
    ] {
        assert_eq!(check_loader_info(&UBUNTU, &raw), bad, "{raw:?}");
    }
}

// --- command shapes in grub.cfg --------------------------------------------

#[test]
fn grub_cfg_command_shapes() {
    // `linux` after the shell keywords before a command: seen, so pins.
    for line in [
        "if linux /boot/vmlinuz rootflags=subvol=/; then true; fi\n",
        "elif linux /boot/vmlinuz rootflags=subvol=/; then true; fi\n",
        "while linux /boot/vmlinuz rootflags=subvolid=5; do true; done\n",
        "until linux /boot/vmlinuz rootflags=subvol=/; do true; done\n",
        "if ! linux /boot/vmlinuz rootflags=subvol=/; then true; fi\n",
    ] {
        assert_eq!(
            check_grub_cfg(line.as_bytes()),
            Err(pinned("grub_cfg")),
            "{line}"
        );
    }
    // Command names that are not plain, and refused commands.
    for line in [
        "{linux /boot/vmlinuz rootflags=subvol=/ }\n",
        "\"linux\" /boot/vmlinuz rootflags=subvol=/\n",
        "'linux' /boot/vmlinuz\n",
        "$k /boot/vmlinuz rootflags=subvol=/\n",
        "${k} /boot/vmlinuz\n",
        "li\\nux /boot/vmlinuz\n",
        "!linux /boot/vmlinuz\n",
        "eval \"linux /boot/vmlinuz rootflags=subvol=/\"\n",
        "module /boot/vmlinuz rootflags=subvol=/\n",
        "module2 /boot/vmlinuz rootflags=subvol=/\n",
        "multiboot /boot/xen.gz\n",
        "multiboot2 /boot/xen.gz\n",
        "xen_hypervisor /boot/xen.gz\n",
        "xen_module /boot/vmlinuz rootflags=subvol=/\n",
    ] {
        let text = format!("linux /boot/vmlinuz ro\n{line}");
        assert_eq!(
            check_grub_cfg(text.as_bytes()),
            Err(unknown("grub_cfg_unknown_command")),
            "{line}"
        );
    }
    // `vt_handoff` other than in the allowed assignment or `$vt_handoff`.
    for line in [
        "set \"vt_handoff=rootflags=subvol=/\"\n",
        "regexp --set=vt_handoff x y\n",
        "set vt_handoff=vt.handoff=7 extra\n",
        "export vt_handoff\n",
        "x=vt_handoff\n",
        "linux /boot/vmlinuz $vt_handoffx\n",
        "linux /boot/vmlinuz vt_handoff\n",
    ] {
        let text = format!("linux /boot/vmlinuz ro\n{line}");
        assert_eq!(
            check_grub_cfg(text.as_bytes()),
            Err(unknown("grub_cfg_variable")),
            "{line}"
        );
    }
    // `load_env` with arguments reads another file.
    for line in ["load_env -f /boot/other.env\n", "load_env vt_handoff\n"] {
        let text = format!("linux /boot/vmlinuz ro\n{line}");
        let got = check_grub_cfg(text.as_bytes());
        assert!(
            got == Err(unknown("grub_cfg_include")) || got == Err(unknown("grub_cfg_variable")),
            "{line}: {got:?}"
        );
    }
    // What stays accepted: plain commands, assignments, `[`, conditions.
    let ok = "if [ x$feature_default_font_path = xy ] ; then\n\
              font=unicode\n\
              else\n\
              font=\"/usr/share/grub/unicode.pf2\"\n\
              fi\n\
              if loadfont $font ; then\n  set gfxmode=auto\nfi\n\
              load_env\n\
              vt_handoff=vt.handoff=7\n\
              linux /boot/vmlinuz ro $vt_handoff\n";
    assert_eq!(check_grub_cfg(ok.as_bytes()), Ok(1));
}

// --- initramfs-tools and /etc/grub.d ---------------------------------------

#[test]
fn initramfs_and_grub_d() {
    assert_eq!(
        check_initramfs_conf(b"MODULES=most\nBUSYBOX=auto\n"),
        Ok(())
    );
    for pin in [
        &b"ROOTFLAGS=\"-o subvolid=5\"\n"[..],
        b"# ROOTFLAGS=\"-o subvol=/\"\n",
    ] {
        assert_eq!(check_initramfs_conf(pin), Err(pinned("initramfs")));
    }
    assert_eq!(
        check_initramfs_conf(&[0xff]),
        Err(unknown("initramfs_unreadable"))
    );
    assert_eq!(check_grub_d_names(&UBUNTU, GRUB_D_NAMES), Ok(()));
    assert_eq!(check_grub_d_names::<&str>(&UBUNTU, &[]), Ok(()));
    for bad in ["06_mine", "10_linux.dpkg-dist", "40_custom~", "readme"] {
        assert_eq!(
            check_grub_d_names(&UBUNTU, &["10_linux", bad]),
            Err(unknown("grub_d_unknown")),
            "{bad}"
        );
    }
    // A hand-written stand-in: the two lines the check reads, then
    // comment lines only.
    let stock = "#!/bin/sh\nexec tail -n +3 $0\n# Test stand-in: no entries below.\n#\n";
    assert_eq!(check_40_custom(&UBUNTU, stock.as_bytes()), Ok(()));
    assert_eq!(
        check_40_custom(&UBUNTU, format!("{stock}\n\n").as_bytes()),
        Ok(())
    );
    for bad in [
        format!("{stock}menuentry x {{\n}}\n"),
        stock.replace("+3", "+4"),
        stock.replace("#!/bin/sh", "#!/bin/bash"),
        "#!/bin/sh\n".to_string(),
        String::new(),
    ] {
        assert_eq!(
            check_40_custom(&UBUNTU, bad.as_bytes()),
            Err(unknown("grub_d_custom")),
            "{bad}"
        );
    }
    assert_eq!(check_41_custom(b"#!/bin/sh\ncat <<EOF\nEOF\n"), Ok(()));
    assert_eq!(
        check_41_custom(b"#!/bin/sh\necho rootflags=subvol=@\n"),
        Err(pinned("grub_d"))
    );
}

#[test]
fn mounts_below_boot() {
    let t = "29 1 0:26 / / rw - btrfs /dev/vda2 rw,subvolid=5,subvol=/\n";
    for (extra, other) in [
        ("50 29 0:60 / /boot/grub rw - tmpfs tmpfs rw\n", true),
        ("50 29 0:60 / /boot/efi/EFI rw - tmpfs tmpfs rw\n", true),
        ("50 29 0:60 / /bootx rw - tmpfs tmpfs rw\n", false),
        ("50 29 0:60 / /boot/efi rw - vfat /dev/vda1 rw\n", false),
    ] {
        let m = parse_boot_mounts(format!("{t}{extra}").as_bytes()).unwrap();
        assert_eq!(m.other_boot_mount, other, "{extra}");
    }
}

#[test]
fn ub24_installer_files_are_accepted() {
    for img in UB24_INSTALLERS {
        let n = img.name;
        // Server: the entry, advanced and recovery; desktop adds the two
        // memtest86+ entries (`linux /boot/memtest86+x64.efi`).
        let linux = if n == "desktop" { 5 } else { 3 };
        assert_eq!(check_grub_cfg(img.grub_cfg), Ok(linux), "{n}");
        // Line 1 of the ESP file ends in a space, as captured.
        assert!(img.esp_grub_cfg.starts_with(b"search.fs_uuid "), "{n}");
        let first = img.esp_grub_cfg.split(|&b| b == b'\n').next().unwrap();
        assert!(first.ends_with(b"root "), "{n}");
        assert_eq!(
            parse_esp_grub_cfg(img.esp_grub_cfg),
            Ok(EspGrubCfg {
                uuid: img.uuid.to_string(),
                prefix: expected_prefix("/"),
            }),
            "{n}"
        );
        assert_eq!(check_cmdline(img.cmdline), Ok(()), "{n}");
        assert_eq!(check_fstab(img.fstab), Ok(()), "{n}");
        assert_eq!(check_default_grub(img.default_grub), Ok(()), "{n}");
        let names: Vec<&str> = img.grub_d.lines().collect();
        assert_eq!(check_grub_d_names(&UBUNTU, &names), Ok(()), "{n}");
        let m = parse_boot_mounts(img.mountinfo).unwrap();
        assert_eq!((m.root.id(), m.root.path()), (TOP_LEVEL_ID, "/"), "{n}");
        assert_eq!(m.root_source, "/dev/vda2", "{n}");
        assert!(!m.boot_mounted && !m.other_boot_mount, "{n}");
        assert_eq!(m.esp_types, ["vfat"], "{n}");
        assert_eq!(check_subvolumes(&m.root, TOP_LEVEL_ID), Ok(()), "{n}");
    }
    // The memtest86+ script by its exact name only.
    let names: Vec<&str> = UB24_DESKTOP.grub_d.lines().collect();
    assert!(names.contains(&"20_memtest86+"));
    for bad in ["20_memtest86", "20_memtest86+.dpkg-old", "20_memtest86+~"] {
        assert_eq!(
            check_grub_d_names(&UBUNTU, &["10_linux", bad]),
            Err(unknown("grub_d_unknown")),
            "{bad}"
        );
    }
}

#[test]
fn ub24_installer_grub_cfg_pinned_is_refused() {
    let cfg = std::str::from_utf8(UB24_DESKTOP.grub_cfg).unwrap();
    // Each kind of `linux` line of the desktop file: the default entry
    // (`$vt_handoff`), the recovery entry (trailing space), memtest86+.
    let lines = [
        " ro  quiet splash $vt_handoff",
        " ro recovery nomodeset dis_ucode_ldr ",
        "linux    /boot/memtest86+x64.efi\n",
        "linux   /boot/memtest86+x64.efi console=ttyS0,115200",
    ];
    for line in lines {
        assert!(cfg.contains(line), "{line:?}");
        for pin in ["rootflags=subvol=@", "rootflags=subvolid=256"] {
            let pinned_line = match line.strip_suffix('\n') {
                Some(l) => format!("{l} {pin}\n"),
                None => format!("{line} {pin}"),
            };
            let bad = cfg.replacen(line, &pinned_line, 1);
            assert_ne!(bad, cfg);
            assert_eq!(
                check_grub_cfg(bad.as_bytes()),
                Err(pinned("grub_cfg")),
                "{line:?} {pin}"
            );
        }
    }
}

#[test]
fn ub24_installer_grubenv_is_accepted() {
    // Rebuilt byte for byte from the `od -c` captures of both installs.
    for env in [
        &include_bytes!("../../pezate-exec-host/tests/fixtures/ub24-installer/server/grubenv")[..],
        &include_bytes!("../../pezate-exec-host/tests/fixtures/ub24-installer/desktop/grubenv")[..],
    ] {
        assert_eq!(env.len(), GRUBENV_SIZE);
        assert_eq!(check_grubenv(&UBUNTU, env), Ok(()));
    }
}

#[test]
fn prev_entry_is_an_entry_name_like_next_entry() {
    assert_eq!(
        check_grubenv(
            &UBUNTU,
            &grubenv("initrdfail=1\nprev_entry=gnulinux-simple\n")
        ),
        Ok(())
    );
    assert_eq!(
        check_grubenv(&UBUNTU, &grubenv("prev_entry=subvol=@\n")),
        Err(pinned("grubenv"))
    );
    assert_eq!(
        check_grubenv(&UBUNTU, &grubenv("prev_entry_x=1\n")),
        Err(unknown("grubenv"))
    );
}

// ---- the Ubuntu 24.04 cloud image, converted to btrfs ----
// (`tests/fixtures/ub24-cloud-btrfs-top/README.txt`)

#[test]
fn ub24_cloud_image_files_are_accepted() {
    let names: Vec<&str> = CLOUD_GRUB_D.lines().collect();
    assert!(names.contains(&TRACK_INITRDLESS_BOOT_FALLBACK_NAME));
    assert_eq!(check_grub_d_names(&UBUNTU, &names), Ok(()));
    // The entry, advanced and recovery.
    assert_eq!(check_grub_cfg(CLOUD_GRUB_CFG), Ok(3));
    assert_eq!(check_default_grub(CLOUD_DEFAULT_GRUB), Ok(()));
    assert_eq!(CLOUD_GRUBENV.len(), GRUBENV_SIZE);
    assert_eq!(check_grubenv(&UBUNTU, CLOUD_GRUBENV), Ok(()));
    // The block the script adds is in the captured grub.cfg.
    let cfg = std::str::from_utf8(CLOUD_GRUB_CFG).unwrap();
    assert!(cfg.contains("### BEGIN /etc/grub.d/01_track_initrdless_boot_fallback ###\n"));
    assert!(cfg.contains("  save_env initrdless_boot_fallback_triggered\n"));
    // The name only by exact match.
    for bad in [
        "01_track_initrdless_boot_fallback~",
        "01_track_initrdless_boot_fallback.dpkg-old",
        "01_track_initrdless_boot",
    ] {
        assert_eq!(
            check_grub_d_names(&UBUNTU, &["10_linux", bad]),
            Err(unknown("grub_d_unknown")),
            "{bad}"
        );
    }
}

#[test]
fn initrdless_boot_fallback_key_with_subvol_pins() {
    assert_eq!(
        check_grubenv(&UBUNTU, &grubenv("initrdless_boot_fallback_triggered=1\n")),
        Ok(())
    );
    assert_eq!(
        check_grubenv(
            &UBUNTU,
            &grubenv("initrdless_boot_fallback_triggered=subvol=@\n")
        ),
        Err(pinned("grubenv"))
    );
    assert_eq!(
        check_grubenv(
            &UBUNTU,
            &grubenv("initrdless_boot_fallback_triggered_x=1\n")
        ),
        Err(unknown("grubenv"))
    );
}

#[test]
fn a_known_script_only_by_size_and_digest() {
    let (body, known) = synthetic_script();
    assert_eq!(check_known_script(&body, &known), Ok(()));
    let bad = Err(unknown("grub_d_unknown"));
    // One byte changed (same size).
    let mut one = body.clone();
    one[3] ^= 0x20;
    assert_eq!(check_known_script(&one, &known), bad);
    // An extra newline.
    let mut nl = body.clone();
    nl.push(b'\n');
    assert_eq!(check_known_script(&nl, &known), bad);
    // The right digest but another size given: refused before hashing.
    let other = KnownScript {
        size: known.size + 1,
        ..known
    };
    assert_eq!(check_known_script(&body, &other), bad);
    assert_eq!(check_known_script(b"", &known), bad);
    // Another digest of the same size.
    let wrong = KnownScript {
        sha256: TRACK_INITRDLESS_BOOT_FALLBACK.sha256,
        ..known
    };
    assert_eq!(check_known_script(&body, &wrong), bad);
}

#[test]
fn the_track_script_uses_the_production_constants() {
    assert_eq!(
        TRACK_INITRDLESS_BOOT_FALLBACK_NAME,
        "01_track_initrdless_boot_fallback"
    );
    assert!(GRUB_D_NAMES.contains(&TRACK_INITRDLESS_BOOT_FALLBACK_NAME));
    assert_eq!(TRACK_INITRDLESS_BOOT_FALLBACK.size, 638);
    assert_eq!(
        TRACK_INITRDLESS_BOOT_FALLBACK.sha256,
        "7fa24121fb3da56e062653752d180b440e82e32cbdb2987ae6dfdd81cc266818"
    );
    // The checker of that name is the known-script check with them: 638
    // bytes of something else are refused, and so is the synthetic script
    // that passes against its own digest.
    let (body, known) = synthetic_script();
    assert_eq!(check_known_script(&body, &known), Ok(()));
    assert_eq!(
        check_01_track_initrdless_boot_fallback(&body),
        Err(unknown("grub_d_unknown"))
    );
    assert_eq!(
        check_01_track_initrdless_boot_fallback(&[b'#'; 638]),
        Err(unknown("grub_d_unknown"))
    );
}

#[test]
fn force_partuuid_is_unknown() {
    // 40-force-partuuid.cfg as Ubuntu's cloud images ship it (the shape;
    // the file was removed from the image used for the fixtures).
    let cfg =
        b"# Force boot by PARTUUID\nGRUB_FORCE_PARTUUID=00000000-0000-0000-0000-000000000000\n";
    assert_eq!(check_default_grub(cfg), Err(unknown("force_partuuid")));
    // Commented out, and other spellings, are refused the same way: the
    // file is searched as text.
    for text in [
        "#GRUB_FORCE_PARTUUID=x\n",
        "export GRUB_FORCE_PARTUUID\n",
        "GRUB_CMDLINE_LINUX=\"\"\nGRUB_FORCE_PARTUUID=\"x\"\n",
    ] {
        assert_eq!(
            check_default_grub(text.as_bytes()),
            Err(unknown("force_partuuid")),
            "{text}"
        );
    }
    // A pin in the same file wins.
    assert_eq!(
        check_default_grub(b"GRUB_FORCE_PARTUUID=x\nGRUB_CMDLINE_LINUX=\"rootflags=subvol=@\"\n"),
        Err(pinned("default_grub"))
    );
    // Lower case or a part of the name is not it.
    assert_eq!(check_default_grub(b"grub_force_partuuid=x\n"), Ok(()));
    assert_eq!(check_default_grub(b"GRUB_FORCE_PART=x\n"), Ok(()));
    assert!(UNKNOWN_DETAILS.contains(&"force_partuuid"));
}

/// A grub.cfg that boots by PARTUUID (what GRUB_FORCE_PARTUUID makes
/// 10_linux write) is unknown force_partuuid, also when the setting was
/// removed but update-grub was not run again. The cloud and installer
/// fixtures use root=UUID= and still pass.
#[test]
fn grub_cfg_booting_by_partuuid_is_force_partuuid() {
    assert_eq!(check_grub_cfg(CLOUD_GRUB_CFG), Ok(3));
    assert!(check_grub_cfg(UB24_DESKTOP.grub_cfg).is_ok());
    let cfg = std::str::from_utf8(CLOUD_GRUB_CFG).unwrap();
    let uuid = "root=UUID=c10d0000-0000-4000-8000-000000000003";
    assert_eq!(cfg.matches(uuid).count(), 3);
    let partuuid = "root=PARTUUID=00000000-0000-0000-0000-000000000000";
    // Every linux line, or only one of them (the recovery entry).
    let all = cfg.replace(uuid, partuuid);
    assert_eq!(
        check_grub_cfg(all.as_bytes()),
        Err(unknown("force_partuuid"))
    );
    let pos = cfg.rfind(uuid).unwrap();
    let one = format!("{}{partuuid}{}", &cfg[..pos], &cfg[pos + uuid.len()..]);
    assert_eq!(
        check_grub_cfg(one.as_bytes()),
        Err(unknown("force_partuuid"))
    );
    // A pin on the same file wins, as in check_default_grub.
    let both = all.replacen(" ro ", " ro rootflags=subvol=@ ", 1);
    assert_eq!(check_grub_cfg(both.as_bytes()), Err(pinned("grub_cfg")));
    // Only on a linux line: a comment or another command says nothing.
    let comment = format!("{cfg}# {partuuid}\necho {partuuid}\n");
    assert_eq!(check_grub_cfg(comment.as_bytes()), Ok(3));
}

/// A row without a measured `/etc/grub.d` list refuses by name, also for
/// no names at all; Ubuntu's list still passes its names and none. The
/// other values of a row not measured refuse by name too.
#[test]
fn an_absent_list_refuses_and_is_never_an_empty_one() {
    let none: [&str; 0] = [];
    assert_eq!(check_grub_d_names(&UBUNTU, &none), Ok(()));
    assert_eq!(check_grub_d_names(&UBUNTU, GRUB_D_NAMES), Ok(()));
    for names in [&none[..], &["10_linux"][..], GRUB_D_NAMES] {
        assert_eq!(
            check_grub_d_names(&DEBIAN, names),
            Err(unknown(GRUB_D_NOT_MEASURED)),
            "{names:?}"
        );
    }
    // A measured but empty list passes no name but none.
    let empty = Distro {
        grub_d_names: Some(&[]),
        ..DEBIAN
    };
    assert_eq!(check_grub_d_names(&empty, &none), Ok(()));
    assert_eq!(
        check_grub_d_names(&empty, &["10_linux"]),
        Err(unknown("grub_d_unknown"))
    );
    let stock = "#!/bin/sh\nexec tail -n +3 $0\n";
    assert_eq!(check_40_custom(&UBUNTU, stock.as_bytes()), Ok(()));
    assert_eq!(
        check_40_custom(&DEBIAN, stock.as_bytes()),
        Err(unknown(GRUB_D_CUSTOM_NOT_MEASURED))
    );
    let env = {
        let mut v = format!("{GRUBENV_HEADER}recordfail=1\n").into_bytes();
        v.resize(GRUBENV_SIZE, b'#');
        v
    };
    assert_eq!(check_grubenv(&UBUNTU, &env), Ok(()));
    assert_eq!(
        check_grubenv(&DEBIAN, &env),
        Err(unknown(GRUBENV_NOT_MEASURED))
    );
    let mut li = vec![6, 0, 0, 0];
    for u in "GRUB 2.06".encode_utf16().chain([0]) {
        li.extend_from_slice(&u.to_le_bytes());
    }
    assert_eq!(check_loader_info(&UBUNTU, &li), Ok(()));
    assert_eq!(
        check_loader_info(&DEBIAN, &li),
        Err(unknown(LOADER_INFO_NOT_MEASURED))
    );
    // os-release: the ID exactly, with a measured release.
    assert_eq!(distro_of_os_release(D12.as_bytes()), Ok(&DEBIAN));
    assert_eq!(distro_of_os_release(U24.as_bytes()), Ok(&UBUNTU));
    for bad in [
        "ID=Debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
        "ID_LIKE=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
        "ID=debian\nID=ubuntu\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n",
    ] {
        assert_eq!(
            distro_of_os_release(bad.as_bytes()),
            Err(unknown("os")),
            "{bad}"
        );
    }
}

/// Ubuntu 24.04's os-release, as the gates need it.
const U24: &str = "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n";
/// Debian 12's.
const D12: &str = "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=bookworm\n";

/// os-release's `VERSION_ID`: read with the rules of `ID` (quotes
/// dropped, exact, once), and only a release of the row is accepted.
/// Ubuntu: 24.04 only; Debian: 12 and 13 (refused further on, by name).
#[test]
fn the_release_is_matched_exactly() {
    assert_eq!(UBUNTU.version_ids, ["24.04"]);
    assert_eq!(DEBIAN.version_ids, ["12", "13"]);
    assert!(UNKNOWN_DETAILS.contains(&RELEASE_NOT_MEASURED));
    assert_eq!(RELEASE_NOT_MEASURED, "release_not_measured");
    for ok in [
        U24,
        "VERSION_ID=\"24.04\"\nID=\"ubuntu\"\nVERSION_CODENAME=\"noble\"\n",
        "ID='ubuntu'\nVERSION_ID='24.04'\nVERSION_CODENAME=noble\n",
    ] {
        assert_eq!(distro_of_os_release(ok.as_bytes()), Ok(&UBUNTU), "{ok}");
    }
    for d in [
        D12,
        "ID=debian\nVERSION_ID=\"13\"\nVERSION_CODENAME=trixie\n",
    ] {
        assert_eq!(distro_of_os_release(d.as_bytes()), Ok(&DEBIAN), "{d}");
    }
    // A release the security-update gate knows but whose boot files
    // were not measured: refused by name.
    for u in [
        "ID=ubuntu\nVERSION_ID=26.04\nVERSION_CODENAME=resolute\n",
        "ID=ubuntu\nVERSION_ID=\"26.04\"\nVERSION_CODENAME=resolute\n",
    ] {
        assert_eq!(
            distro_of_os_release(u.as_bytes()),
            Err(unknown(RELEASE_NOT_MEASURED)),
            "{u}"
        );
    }
    // Any other release, a missing or repeated key, an unclosed quote,
    // or a codename that is not the release's: unknown `os`, as an
    // unknown, missing or repeated `ID` is.
    for bad in [
        "ID=ubuntu\nVERSION_ID=22.04\nVERSION_CODENAME=jammy\n",
        "ID=ubuntu\nVERSION_ID=25.10\nVERSION_CODENAME=questing\n",
        "ID=ubuntu\nVERSION_ID=24.10\nVERSION_CODENAME=oracular\n",
        "ID=ubuntu\nVERSION_ID=24.04.1\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=\"24.10\"\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=\"24.04 LTS\"\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=\"24.04\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\n#VERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION=\"24.04 LTS\"\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_ID=26.04\nVERSION_CODENAME=noble\n",
        "ID=ubuntu\nVERSION_ID=24.04\n",
        "ID=ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=resolute\n",
        "ID=ubuntu\nVERSION_ID=26.04\nVERSION_CODENAME=noble\n",
        "ID=fedora\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        "ID=Ubuntu\nVERSION_ID=24.04\nVERSION_CODENAME=noble\n",
        "ID=debian\nVERSION_ID=11\nVERSION_CODENAME=bullseye\n",
        "ID=debian\nVERSION_CODENAME=trixie\n",
        "ID=debian\nVERSION_ID=12\nVERSION_CODENAME=trixie\n",
    ] {
        assert_eq!(
            distro_of_os_release(bad.as_bytes()),
            Err(unknown("os")),
            "{bad}"
        );
    }
    assert_eq!(release("ubuntu", "24.04"), Ok(&UBUNTU));
    assert_eq!(
        release("ubuntu", "26.04"),
        Err(unknown(RELEASE_NOT_MEASURED))
    );
    assert_eq!(
        release("ubuntu", "24.04.1"),
        Err(unknown(RELEASE_NOT_MEASURED))
    );
    assert_eq!(release("debian", "11"), Err(unknown(RELEASE_NOT_MEASURED)));
    assert_eq!(release("Ubuntu", "24.04"), Err(unknown("os")));
}

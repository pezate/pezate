// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use crate::boot::{self, path_class, under, usr_form, BOOT_PATH};
use crate::diff::{classify, codes};
use crate::{txn_hash, Change, Resolution};

fn change(name: &str) -> Change {
    Change {
        name: name.into(),
        arch: "amd64".into(),
        from: Some("1".into()),
        to: Some("2".into()),
        origin: None,
        files: None,
    }
}

#[test]
fn the_hash_does_not_depend_on_the_order() {
    let a = Resolution {
        changes: vec![change("a"), change("b")],
        pins_by_pattern: false,
    };
    let b = Resolution {
        changes: vec![change("b"), change("a")],
        pins_by_pattern: false,
    };
    assert_eq!(txn_hash(&a).unwrap(), txn_hash(&b).unwrap());
    let c = Resolution {
        changes: vec![change("a")],
        pins_by_pattern: false,
    };
    assert_ne!(txn_hash(&a).unwrap(), txn_hash(&c).unwrap());
    // The wire shape is unchanged: unknown fields are refused.
    let raw = br#"{"changes":[{"name":"a","arch":"amd64","x":1}]}"#;
    assert!(serde_json::from_slice::<Resolution>(raw).is_err());
}

#[test]
fn merged_usr_spellings_are_one_place() {
    assert_eq!(usr_form("/lib/grub/x"), "/usr/lib/grub/x");
    assert_eq!(usr_form("/sbin"), "/usr/sbin");
    assert_eq!(usr_form("/lib64/ld"), "/usr/lib64/ld");
    assert_eq!(usr_form("/library/x"), "/library/x");
    assert_eq!(usr_form("/usr/lib/x"), "/usr/lib/x");
    assert_eq!(usr_form("/etc/x"), "/etc/x");
    for p in [
        "/lib/grub/x86_64-efi/core.efi",
        "/lib/shim/shimx64.efi",
        "/lib/systemd/boot/efi/systemd-bootx64.efi",
        "/lib/kernel/install.d/50-depmod.install",
        "/usr/lib/modules/6.8.0/kernel",
        "/lib/linux/triggers/x",
        "/efi/EFI/x",
        "/etc/kernel-img.conf",
    ] {
        assert_eq!(path_class(p), Some(BOOT_PATH), "{p}");
    }
    // A trigger watching one spelling sees the other.
    assert!(under("/lib/udev", "/usr/lib/udev/rules.d/x"));
    assert!(under("/usr/lib/udev", "/lib/udev/rules.d/x"));
    assert!(!under("/lib/udev", "/lib/udevx"));
    for p in ["/lib", "/usr/lib", "/libx/grub", "/usr/lib/linuxx"] {
        assert_eq!(path_class(p), None, "{p}");
    }
}

#[test]
fn names_and_triggers() {
    assert_eq!(boot::name_class("linux-image-6.8.0"), Some(boot::KERNEL));
    assert_eq!(
        boot::name_class("dracut-core"),
        Some(boot::INITRAMFS_GENERATOR)
    );
    assert_eq!(boot::name_class("openssl"), None);
    let t = boot::parse_triggers(b"interest-noawait /lib/x/\n").unwrap();
    assert_eq!(t.interest_paths, vec!["/lib/x".to_string()]);
    assert!(boot::parse_triggers(b"activate a b\n").is_err());
}

/// dracut's hook and configuration paths (dracut(8), dracut.conf(5)) and
/// kernel-install(8)'s plugin directories and the kernel hook directories
/// are boot parts, in either merged-`/usr` spelling; a sibling whose name
/// only starts the same is not.
#[test]
fn dracut_and_kernel_install_paths_are_boot_parts() {
    for (p, c) in [
        ("/usr/lib/dracut", boot::INITRAMFS_HOOK),
        ("/usr/lib/dracut/dracut-functions.sh", boot::INITRAMFS_HOOK),
        (
            "/usr/lib/dracut/modules.d/90crypt/module-setup.sh",
            boot::INITRAMFS_HOOK,
        ),
        (
            "/usr/lib/dracut/dracut.conf.d/01-dist.conf",
            boot::INITRAMFS_HOOK,
        ),
        (
            "/lib/dracut/modules.d/90crypt/module-setup.sh",
            boot::INITRAMFS_HOOK,
        ),
        (
            "/lib/dracut/dracut.conf.d/01-dist.conf",
            boot::INITRAMFS_HOOK,
        ),
        ("/etc/dracut.conf", boot::INITRAMFS_HOOK),
        ("/etc/dracut.conf.d", boot::INITRAMFS_HOOK),
        ("/etc/dracut.conf.d/10-local.conf", boot::INITRAMFS_HOOK),
        ("/usr/lib/kernel/install.d", BOOT_PATH),
        ("/usr/lib/kernel/install.d/50-dracut.install", BOOT_PATH),
        ("/lib/kernel/install.d/50-dracut.install", BOOT_PATH),
        ("/etc/kernel/install.d/50-dracut.install", BOOT_PATH),
        ("/etc/kernel/postinst.d/dracut", BOOT_PATH),
        ("/etc/kernel/postrm.d/dracut", BOOT_PATH),
        ("/etc/kernel/preinst.d/x", BOOT_PATH),
        ("/etc/kernel/prerm.d/x", BOOT_PATH),
    ] {
        assert_eq!(path_class(p), Some(c), "{p}");
    }
    for p in [
        "/etc/dracut.confx",
        "/etc/dracut.conf.dx",
        "/etc/dracut",
        "/usr/lib/dracutx",
        "/lib/dracutx/x",
        "/usr/share/dracut",
        "/etc/kernelx/postinst.d/x",
        "/usr/lib/kernelx/install.d/x",
    ] {
        assert_eq!(path_class(p), None, "{p}");
    }
}

#[test]
fn dracut_packages_build_the_initramfs() {
    for n in [
        "dracut",
        "dracut-core",
        "dracut-install",
        "dracut-network",
        "dracut-squash",
    ] {
        assert_eq!(boot::name_class(n), Some(boot::INITRAMFS_GENERATOR), "{n}");
    }
}

/// The setup's limit on `signers.d` (`pezate-config-apply`'s
/// `approver::MAX_SIGNERS`) is this reader's: the setup never leaves a
/// directory this reader refuses. Both read as text, since neither crate
/// links the other (and `signers` is behind the feature `read`).
#[test]
fn the_setups_signer_limit_is_the_readers() {
    fn value(src: &str, name: &str) -> usize {
        let start = format!("pub const {name}: usize = ");
        let rest = &src[src.find(&start).unwrap() + start.len()..];
        rest[..rest.find(';').unwrap()].parse().unwrap()
    }
    let reader = include_str!("signers.rs");
    let setup = include_str!("../../pezate-config-apply/src/approver.rs");
    let n = value(reader, "MAX_TRUST_ENTRIES");
    assert_eq!(value(setup, "MAX_SIGNERS"), n);
    assert_eq!(n, 256);
}

/// The archive keyrings and the network setup tools of both Ubuntu and
/// Debian are core packages, by their binary name and by their source
/// name; a look-alike name is not.
#[test]
fn keyrings_and_network_setup_are_core_packages() {
    let none = classify::Facts::default();
    for n in [
        "ubuntu-keyring",
        "debian-archive-keyring",
        "netplan.io",
        "ifupdown",
    ] {
        assert!(classify::DIFF_CORE_PACKAGES.contains(&n), "{n}");
        assert!(classify::DIFF_CORE_SOURCES.contains(&n), "{n}");
        assert_eq!(
            classify::words(n, &none),
            vec![codes::DIFF_CORE_PACKAGE],
            "{n}"
        );
        let by_source = classify::Facts {
            source: n.into(),
            ..Default::default()
        };
        assert_eq!(
            classify::words("demo-bin", &by_source),
            vec![codes::DIFF_CORE_PACKAGE],
            "{n}"
        );
    }
    for n in ["debian-archive-keyring-demo", "ifupdown-demo"] {
        assert!(classify::words(n, &none).is_empty(), "{n}");
    }
}

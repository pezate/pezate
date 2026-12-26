// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Gate 1 of the boot-pin and boot-part checks: V1 and V2 refuse a host whose boot
//! configuration would make a rollback ineffective, and a plan that
//! installs a new package or touches a boot part. After the reboot of a
//! rollback, the booted subvolume must be known and the running
//! kernel must have its modules in the restored root.

use super::*;

fn step(name: &str, from: &str) -> Step {
    Step::Package(PackageStep {
        action: PackageAction::Upgrade,
        name: name.into(),
        from: from.into(),
        to: Some("2".into()),
        cves: vec![],
    })
}

fn change(name: &str, from: Option<&str>) -> Change {
    Change {
        name: name.into(),
        arch: "amd64".into(),
        from: from.map(str::to_string),
        to: Some("2".into()),
        origin: None,
        files: None,
    }
}

#[test]
fn the_codes_are_stable() {
    assert_eq!(
        boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        "rollback_ineffective_subvol_pinned"
    );
    assert_eq!(
        boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
        "rollback_boot_config_unknown"
    );
    assert_eq!(boot::BOOT_OUTSIDE_SNAPSHOT, "boot_outside_snapshot");
    assert_eq!(
        boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST,
        "new_package_on_boot_eligible_host"
    );
    assert_eq!(ROLLBACK_KERNEL_MISMATCH, "rollback_kernel_mismatch");
    assert_eq!(boot::TOP_LEVEL_BOOT, "top_level_boot");
    assert_eq!(boot::FILES_UNKNOWN, "files_unknown");
    for list in [
        boot::PINNED_DETAILS,
        boot::UNKNOWN_DETAILS,
        boot::SWAP_DETAILS,
        boot::CLASSES,
    ] {
        for (i, d) in list.iter().enumerate() {
            assert!(!list[..i].contains(d), "{d}");
            assert!(d.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
    }
}

#[test]
fn a_host_that_fails_the_boot_check_refuses_at_v1() {
    for f in [
        BootFinding {
            code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
            detail: "cmdline",
        },
        BootFinding {
            code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            detail: "bios",
        },
        // A host that has dracut: its configuration is not read for a
        // pin, so nothing is applied that could not be rolled back.
        BootFinding {
            code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            detail: "dracut",
        },
    ] {
        assert!(
            boot::PINNED_DETAILS.contains(&f.detail) || boot::UNKNOWN_DETAILS.contains(&f.detail),
            "{}",
            f.detail
        );
        let mut x = exec(SecondSigner::Same, &[]);
        x.host.boot_finding = Some(f);
        // A hand-off at V1 (stage 2): a rollback would not take effect.
        assert_eq!(handed_off(&mut x, &procedure("pp-1", vec![])), [f.code]);
        assert_eq!(x.boot_check(), Some(Err(f)));
        assert_eq!(x.take_boot_refusal(), None, "nothing refused");
        // The packages are looked at too: every finding is collected.
        assert_eq!(x.host.boot_class_asked.borrow().len(), 1);
    }
}

#[test]
fn an_unknown_code_from_the_host_is_unknown() {
    let mut x = exec(SecondSigner::Same, &[]);
    x.host.boot_finding = Some(BootFinding {
        code: "something_else",
        detail: "os",
    });
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![])),
        [boot::ROLLBACK_BOOT_CONFIG_UNKNOWN]
    );
}

/// A host that does not override the method is never taken as passing.
#[test]
fn the_trait_defaults_refuse() {
    struct Bare;
    impl Bare {
        fn get(&self) -> (Result<(), BootFinding>, bool, bool) {
            (
                Host::boot_config(self),
                Host::package_boot_class(self, "openssl", None).is_err(),
                Host::running_kernel(self).is_err(),
            )
        }
    }
    // Only these four methods are called; the others are never reached.
    #[allow(clippy::unimplemented)]
    impl Host for Bare {
        fn now(&self) -> String {
            unimplemented!()
        }
        fn random_id(&mut self) -> Result<String, HostError> {
            unimplemented!()
        }
        fn packages(&self) -> Result<Packages, HostError> {
            unimplemented!()
        }
        fn resolve(&self, _: &[(String, String)]) -> Result<Resolution, HostError> {
            unimplemented!()
        }
        fn snapshot(&mut self) -> Result<String, HostError> {
            unimplemented!()
        }
        fn apply(&mut self, _: &Resolution) -> Result<(), HostError> {
            unimplemented!()
        }
        fn package_manager_busy(&mut self) -> Result<bool, HostError> {
            unimplemented!()
        }
        fn hold(&mut self, _: &str, _: bool) -> Result<(), HostError> {
            unimplemented!()
        }
        fn unit(&mut self, _: UnitAction, _: &str) -> Result<(), HostError> {
            unimplemented!()
        }
        fn file_info(&self, _: &str) -> Result<FileInfo, HostError> {
            unimplemented!()
        }
        fn file_writable(&self, _: &str) -> Result<bool, HostError> {
            unimplemented!()
        }
        fn file_selinux_labelled(&self, _: &str) -> Result<bool, HostError> {
            unimplemented!()
        }
        fn root_subvolume(&self) -> Result<RootSubvolume, HostError> {
            unimplemented!()
        }
        fn btrfs_present(&self) -> bool {
            unimplemented!()
        }
        fn write_file(&mut self, _: &str, _: Option<&str>, _: &str) -> Result<(), HostError> {
            unimplemented!()
        }
        fn check(&mut self, _: &CheckStep) -> Result<(), HostError> {
            unimplemented!()
        }
        fn package_units(&self, _: &str, _: Option<&str>) -> Result<Vec<String>, HostError> {
            unimplemented!()
        }
        fn unit_status(&mut self, _: &str) -> Result<UnitStatus, HostError> {
            unimplemented!()
        }
        fn ephemeral_port_range(&self) -> (u16, u16) {
            unimplemented!()
        }
        fn sleep(&mut self, _: u64) {
            unimplemented!()
        }
        fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
            unimplemented!()
        }
        fn failed_units(&mut self) -> Result<u32, HostError> {
            unimplemented!()
        }
        fn healthcheck_definitions(&mut self, _: &[String]) -> Definitions {
            unimplemented!()
        }
        fn rollback(&mut self, _: &str) -> Result<Rollback, HostError> {
            unimplemented!()
        }
        fn check_snapshot(&mut self, _: &str, _: &str) -> Result<(), HostError> {
            unimplemented!()
        }
        fn same_subvolume_as_root(&self, _: &str) -> Placement {
            unimplemented!()
        }
        fn boot_id(&self) -> Result<String, HostError> {
            unimplemented!()
        }
        fn snapshot_position(&mut self) -> Result<SnapshotPosition, HostError> {
            unimplemented!()
        }
        fn rollback_target(&mut self) -> Option<String> {
            unimplemented!()
        }
        fn persist(&mut self, _: &[u8]) -> Result<(), HostError> {
            unimplemented!()
        }
    }
    let (cfg, files, kernel) = Bare.get();
    assert_eq!(
        cfg,
        Err(BootFinding {
            code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            detail: boot::NOT_CHECKED,
        })
    );
    assert!(files && kernel);
    // Nor is dpkg taken as finished (V2's `dpkg_interrupted`).
    assert_eq!(
        Host::dpkg_interrupted(&Bare).unwrap_err().code,
        DPKG_STATE_UNCHECKED
    );
}

#[test]
fn a_boot_package_by_name_is_refused_at_v1() {
    for (name, class) in [
        ("linux-image-6.8.0-49-generic", boot::KERNEL),
        ("linux-libc-dev", boot::KERNEL),
        ("linux-firmware", boot::FIRMWARE),
        ("grub-efi-amd64-signed", boot::BOOT_LOADER),
        ("shim-signed", boot::SHIM),
        ("intel-microcode", boot::MICROCODE),
        ("initramfs-tools-core", boot::INITRAMFS_GENERATOR),
        ("nvidia-dkms-535", boot::KERNEL),
    ] {
        let mut x = exec(SecondSigner::Same, &[]);
        x.cfg.package_allow.push(name.into());
        x.host.installed.push((name.into(), "1".into()));
        let p = procedure("pp-1", vec![step(name, "1")]);
        assert_eq!(
            handed_off(&mut x, &p),
            [boot::BOOT_OUTSIDE_SNAPSHOT],
            "{name}"
        );
        assert_eq!(x.hand_offs[0].outside_scope, [class], "{name}");
    }
}

#[test]
fn a_package_with_boot_files_or_an_unreadable_list_is_refused_at_v1() {
    let mut x = exec(SecondSigner::Same, &[]);
    x.host.boot_class = vec![("openssl".into(), boot::INITRAMFS_HOOK)];
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![])),
        [boot::BOOT_OUTSIDE_SNAPSHOT]
    );
    assert_eq!(x.hand_offs[0].outside_scope, [boot::INITRAMFS_HOOK]);
    assert_eq!(
        x.host.boot_class_asked.borrow().as_slice(),
        [("openssl".to_string(), None)]
    );

    let mut x = exec(SecondSigner::Same, &[]);
    x.host.boot_files_unreadable = vec!["openssl".into()];
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![])),
        [boot::BOOT_OUTSIDE_SNAPSHOT]
    );
    assert_eq!(x.hand_offs[0].outside_scope, [boot::FILES_UNKNOWN]);
}

#[test]
fn a_plan_that_passes_is_accepted_and_runs() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(x.boot_check(), Some(Ok(())));
    assert_eq!(x.take_boot_refusal(), None);
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
    // V1, `show` and V2 all asked, `show` and V2 with the resolution's
    // architecture.
    assert_eq!(x.host.boot_asked.get(), 3);
    let amd64 = ("openssl".to_string(), Some("amd64".to_string()));
    assert_eq!(
        x.host.boot_class_asked.borrow().as_slice(),
        [("openssl".to_string(), None), amd64.clone(), amd64]
    );
}

/// A plan with an extra change `extra` (`from` installed or not), with
/// `boot_class` the host's answer for it.
fn tweaked(k: &Key, extra: Option<Change>, boot_class: &[(&str, &'static str)]) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.extra = extra;
    x.host.boot_class = boot_class
        .iter()
        .map(|(n, c)| ((*n).to_string(), *c))
        .collect();
    x
}

/// An extra change, the host's boot class for packages, and the refusal.
type PackageCase = (
    Option<Change>,
    Vec<(&'static str, &'static str)>,
    BootRefusal,
);

/// The refusals of gate 1 for a package of the resolution, as `show` and
/// V2 give them.
fn package_refusals() -> Vec<PackageCase> {
    vec![
        // A package pulled in that is not installed yet.
        (
            Some(change("linux-image-6.8.0-49-generic", None)),
            vec![],
            BootRefusal {
                code: boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST,
                detail: None,
                class: None,
                package: Some("linux-image-6.8.0-49-generic".into()),
            },
        ),
        // A boot package pulled in.
        (
            Some(change("grub-common", Some("1"))),
            vec![],
            BootRefusal {
                code: boot::BOOT_OUTSIDE_SNAPSHOT,
                detail: Some(boot::TOP_LEVEL_BOOT),
                class: Some(boot::BOOT_LOADER),
                package: Some("grub-common".into()),
            },
        ),
        // A package pulled in with files under /boot.
        (
            Some(change("libfoo1", Some("1"))),
            vec![("libfoo1", boot::BOOT_PATH)],
            BootRefusal {
                code: boot::BOOT_OUTSIDE_SNAPSHOT,
                detail: Some(boot::TOP_LEVEL_BOOT),
                class: Some(boot::BOOT_PATH),
                package: Some("libfoo1".into()),
            },
        ),
    ]
}

/// The refusal saved with the procedure, as `list` gives it.
fn saved_refusal(r: &BootRefusal) -> serde_json::Value {
    let mut v = serde_json::json!({ "code": r.code });
    for (k, f) in [("detail", r.detail), ("class", r.class)] {
        if let Some(f) = f {
            v[k] = f.into();
        }
    }
    if let Some(p) = &r.package {
        v["package"] = p.as_str().into();
    }
    v
}

#[test]
fn show_refuses_what_v2_would_refuse() {
    let k = Key::new(1);
    for (i, (extra, class, refusal)) in package_refusals().into_iter().enumerate() {
        // The resolution changes after V1 (a package pulled in that V1
        // would have found makes a hand-off there instead).
        let mut x = tweaked(&k, None, &class);
        submit(&mut x, &procedure("pp-1", vec![])).unwrap();
        x.host.extra = extra;
        assert_eq!(x.show("pp-1").unwrap_err(), no(refusal.code), "{i}");
        // Never offered for signing: invalid, with the refusal saved.
        assert_eq!(x.state("pp-1"), Some(State::Invalid), "{i}");
        let p = saved_plan(&x, "pp-1");
        assert_eq!(p["reason"], refusal.code, "{i}");
        assert_eq!(p["boot_refusal"], saved_refusal(&refusal), "{i}");
        assert!(p["issued"].is_null(), "{i}");
        assert_eq!(x.take_boot_refusal(), Some(refusal), "{i}");
        assert_eq!(x.show("pp-1").unwrap_err(), no("not_pending"), "{i}");
    }
    // The boot configuration, read again at `show`.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    x.host.boot_finding = Some(BootFinding {
        code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
        detail: "fstab",
    });
    assert_eq!(
        x.show("pp-1").unwrap_err(),
        no(boot::ROLLBACK_BOOT_CONFIG_UNKNOWN)
    );
    assert_eq!(x.state("pp-1"), Some(State::Invalid));
}

#[test]
fn v2_refuses_before_step_0() {
    let k = Key::new(1);
    let config = BootFinding {
        code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        detail: "default_grub",
    };
    // (extra change, the host's class for it at the run, refusal). Shown
    // and approved before the host changed: the configuration, or a
    // package's files (the resolution, and so the approval, unchanged).
    let cases = [
        (None, vec![], BootRefusal::from(config)),
        (
            Some(change("libfoo1", Some("1"))),
            vec![("libfoo1".to_string(), boot::BOOT_PATH)],
            BootRefusal {
                code: boot::BOOT_OUTSIDE_SNAPSHOT,
                detail: Some(boot::TOP_LEVEL_BOOT),
                class: Some(boot::BOOT_PATH),
                package: Some("libfoo1".into()),
            },
        ),
    ];
    for (i, (extra, class, refusal)) in cases.into_iter().enumerate() {
        let mut x = tweaked(&k, extra, &[]);
        submit(&mut x, &procedure("pp-1", vec![])).unwrap();
        let shown = x.show("pp-1").unwrap();
        let sig = k.sign(shown.record.as_bytes());
        x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
            .unwrap();
        if !shown.marks.second_stage().is_empty() {
            let sh = x.show_second("pp-1").unwrap();
            let sig2 = k.sign(sh.stage2.as_bytes());
            x.approve_dangerous("pp-1", &sh.plan_hash, &sig2).unwrap();
        }
        if i == 0 {
            x.host.boot_finding = Some(config);
        }
        x.host.boot_class = class;
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::Invalid, Some(refusal.code)),
            "{i}"
        );
        // Nothing ran: no snapshot, no apply.
        assert!(x.host.log.is_empty(), "{i}: {:?}", x.host.log);
        let p = saved_plan(&x, "pp-1");
        assert_eq!(p["boot_refusal"], saved_refusal(&refusal), "{i}");
        assert_eq!(x.take_boot_refusal(), Some(refusal), "{i}");
    }
}

#[test]
fn the_kernel_after_the_reboot_is_checked() {
    let k = Key::new(1);
    let at = position(Some("43"), Some("43"));
    type Case = (
        Option<Result<RunningKernel, &'static str>>,
        State,
        Option<&'static str>,
    );
    let cases: [Case; 5] = [
        (None, State::RolledBack, Some("fake_failure")),
        (
            Some(Ok(RunningKernel {
                release: "6.8.0-49-generic".into(),
                modules: false,
            })),
            State::NeedsAttention,
            Some(ROLLBACK_KERNEL_MISMATCH),
        ),
        (
            Some(Ok(RunningKernel {
                release: "../../etc".into(),
                modules: true,
            })),
            State::NeedsAttention,
            Some(ROLLBACK_UNVERIFIED),
        ),
        (
            Some(Ok(RunningKernel {
                release: "6.8/x".into(),
                modules: false,
            })),
            State::NeedsAttention,
            Some(ROLLBACK_UNVERIFIED),
        ),
        (
            Some(Err("osrelease_unreadable")),
            State::NeedsAttention,
            Some(ROLLBACK_UNVERIFIED),
        ),
    ];
    for (i, (kernel, state, reason)) in cases.into_iter().enumerate() {
        let x = awaiting_reboot(&k, at.clone());
        let mut fresh = Fake::new();
        fresh.boot = "boot-2".into();
        fresh.position = at.clone();
        fresh.root = Some(ON_TARGET);
        fresh.kernel = kernel;
        let y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
        assert_eq!(y.state("pp-1"), Some(state), "{i}");
        let p = saved_plan(&y, "pp-1");
        assert_eq!(p["reason"].as_str(), reason, "{i}");
        if reason == Some(ROLLBACK_KERNEL_MISMATCH) {
            assert_eq!(p["kernel_release"], "6.8.0-49-generic");
            assert_eq!(y.kernel_release("pp-1"), Some("6.8.0-49-generic"));
        } else {
            assert!(p.get("kernel_release").is_none(), "{i}");
            assert_eq!(y.kernel_release("pp-1"), None);
        }
    }
}

#[test]
fn the_kernel_is_not_read_when_the_landing_fails() {
    let k = Key::new(1);
    let x = awaiting_reboot(&k, position(Some("43"), Some("41")));
    let mut fresh = Fake::new();
    fresh.boot = "boot-2".into();
    fresh.position = position(Some("43"), Some("41"));
    fresh.kernel = Some(Ok(RunningKernel {
        release: "6.8.0-49-generic".into(),
        modules: false,
    }));
    let y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
    let p = saved_plan(&y, "pp-1");
    assert_eq!(p["reason"], ROLLBACK_NOT_BOOTED);
    assert!(p.get("kernel_release").is_none());
}

#[test]
fn name_rules() {
    for n in [
        "linux-image-generic",
        "linux-headers-6.8.0-49",
        "linux-modules-extra-6.8.0-49-generic",
        "linux-generic-hwe-24.04",
        "linux-tools-common",
        "linux-base",
        "dkms",
        "zfs-dkms",
        "grub2-common",
        "grub",
        "systemd-boot-efi",
        "shim",
        "mokutil",
        "amd64-microcode",
        "secureboot-db",
        "fwupd-signed",
        "initramfs-tools",
        "busybox-initramfs",
        "cryptsetup-initramfs",
        "dracut-core",
        "klibc-utils",
    ] {
        assert!(boot::name_class(n).is_some(), "{n}");
    }
    for n in ["openssl", "libssl3", "linux", "grubby", "dkmsx", "systemd"] {
        assert!(boot::name_class(n).is_none(), "{n}");
    }
}

#[test]
fn path_rules() {
    for (p, c) in [
        ("/boot", boot::BOOT_PATH),
        ("/boot/vmlinuz-6.8.0-49-generic", boot::BOOT_PATH),
        ("/boot/efi/EFI/ubuntu/shimx64.efi", boot::BOOT_PATH),
        ("/lib/modules/6.8.0-49-generic/kernel", boot::BOOT_PATH),
        ("/usr/lib/modules", boot::BOOT_PATH),
        ("/lib/firmware", boot::BOOT_PATH),
        ("/usr/lib/systemd/boot/efi/x.efi", boot::BOOT_PATH),
        ("/etc/kernel/postinst.d/zz-update-grub", boot::BOOT_PATH),
        ("/etc/initramfs/post-update.d/flash-kernel", boot::BOOT_PATH),
        ("/etc/default/grub", boot::BOOT_CONFIG),
        ("/etc/default/grub.d/50-cloudimg.cfg", boot::BOOT_CONFIG),
        ("/etc/grub.d/10_linux", boot::BOOT_CONFIG),
        ("/usr/share/grub/default/grub", boot::BOOT_CONFIG),
        ("/usr/share/initramfs-tools/hooks/x", boot::INITRAMFS_HOOK),
        ("/etc/initramfs-tools/conf.d/x", boot::INITRAMFS_HOOK),
        ("/etc/initramfs/x", boot::INITRAMFS_HOOK),
    ] {
        assert_eq!(boot::path_class(p), Some(c), "{p}");
    }
    for p in [
        "/.",
        "/etc",
        "/usr/lib",
        "/lib",
        "/bootx",
        "/etc/default/grubby",
        "/etc/default",
        "/usr/share/doc/grub",
        "/usr/lib/x86_64-linux-gnu/libssl.so.3",
    ] {
        assert_eq!(boot::path_class(p), None, "{p}");
    }
}

/// dracut's packages, hooks and configuration count as boot parts in
/// gate 1 as much as initramfs-tools' do.
#[test]
fn dracut_names_and_paths_are_boot_parts() {
    for n in ["dracut", "dracut-core", "dracut-install", "dracut-network"] {
        assert_eq!(boot::name_class(n), Some(boot::INITRAMFS_GENERATOR), "{n}");
    }
    for (p, c) in [
        (
            "/usr/lib/dracut/modules.d/90x/module-setup.sh",
            boot::INITRAMFS_HOOK,
        ),
        ("/lib/dracut/dracut.conf.d/x.conf", boot::INITRAMFS_HOOK),
        ("/etc/dracut.conf", boot::INITRAMFS_HOOK),
        ("/etc/dracut.conf.d/x.conf", boot::INITRAMFS_HOOK),
        ("/etc/kernel/install.d/50-dracut.install", boot::BOOT_PATH),
        (
            "/usr/lib/kernel/install.d/50-dracut.install",
            boot::BOOT_PATH,
        ),
    ] {
        assert_eq!(boot::path_class(p), Some(c), "{p}");
    }
    for p in ["/etc/dracut.confx", "/usr/lib/dracutx"] {
        assert_eq!(boot::path_class(p), None, "{p}");
    }
}

/// Gate 1 compares every boot directory in its merged-`/usr` form, so
/// a file list that names a boot file through `/lib` or through `/usr/lib`
/// is a boot part either way: the `/lib` spelling of a `/usr/lib` entry
/// (and the reverse) refuses too, which a plain prefix match on the
/// listed spelling would have let through.
#[test]
fn both_spellings_of_a_merged_usr_path_are_boot_parts() {
    for p in [
        "/lib/modules/6.8.0-49-generic/kernel/fs/ext4/ext4.ko.zst",
        "/usr/lib/modules/6.8.0-49-generic/modules.dep",
        "/lib/grub/x86_64-efi/normal.mod",
        "/usr/lib/grub/x86_64-efi/normal.mod",
        "/lib/shim/shimx64.efi.signed",
        "/lib/kernel/install.d/50-depmod.install",
        "/lib/linux/triggers/x",
        "/lib/systemd/boot/efi/systemd-bootx64.efi",
        "/usr/lib/firmware/regulatory.db",
        "/efi/EFI/BOOT/BOOTX64.EFI",
        "/etc/kernel-img.conf",
    ] {
        assert_eq!(boot::path_class(p), Some(boot::BOOT_PATH), "{p}");
    }
    // A sibling whose name only starts the same is not one.
    for p in [
        "/lib/modules-load.d/x.conf",
        "/usr/lib/grubby",
        "/lib/linuxx",
    ] {
        assert_eq!(boot::path_class(p), None, "{p}");
    }
}

#[test]
fn triggers_rules() {
    let t = boot::parse_triggers(b"# c\n\nactivate-noawait update-initramfs\n").unwrap();
    assert!(t.activates_initramfs);
    let t = boot::parse_triggers(b"interest-noawait /usr/lib/x/\ninterest ldconfig\n").unwrap();
    assert!(!t.activates_initramfs);
    assert_eq!(t.interest_paths, vec!["/usr/lib/x".to_string()]);
    let t = boot::parse_triggers(b"activate ldconfig\n").unwrap();
    assert!(!t.activates_initramfs);
    for bad in [
        &b"activate\n"[..],
        b"activate a b\n",
        b"frobnicate x\n",
        b"\xff\n",
        b"activate update-initramfs\x07\n",
    ] {
        assert!(boot::parse_triggers(bad).is_err(), "{bad:?}");
    }
    assert!(boot::parse_triggers(&vec![b'#'; boot::MAX_TRIGGERS + 1]).is_err());
}

#[test]
fn release_rules() {
    for r in [
        "6.8.0-49-generic",
        "6.8.0-1012-aws",
        "5.15.0+1",
        "6.1~rc1_x",
    ] {
        assert!(boot::release_ok(r), "{r}");
    }
    for r in [
        "",
        ".",
        "..",
        "6.8..0",
        "6.8/0",
        "-6.8",
        "6.8 0",
        "6.8\n",
        &"a".repeat(boot::MAX_RELEASE + 1),
    ] {
        assert!(!boot::release_ok(r), "{r:?}");
    }
    let k = |release: &str, modules| RunningKernel {
        release: release.into(),
        modules,
    };
    assert_eq!(boot::check_kernel(Ok(&k("6.8.0-49-generic", true))), Ok(()));
    assert_eq!(
        boot::check_kernel(Ok(&k("6.8.0-49-generic", false))),
        Err(ROLLBACK_KERNEL_MISMATCH)
    );
    assert_eq!(
        boot::check_kernel(Ok(&k("..", true))),
        Err(ROLLBACK_UNVERIFIED)
    );
    assert_eq!(boot::check_kernel(Err(())), Err(ROLLBACK_UNVERIFIED));
}

/// `/` not at the top level (a form A host after a rollback) is a
/// host-level warning in `status`, read from gate 1's last answer; gate 1
/// still refuses the same way. Any other finding gives no such warning.
#[test]
fn a_root_not_at_the_top_level_is_a_status_warning() {
    let code = pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING;
    let pinned = BootFinding {
        code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        detail: boot::NEXT_UPDATE_PINS,
    };
    assert_eq!(boot::NEXT_UPDATE_PINS, "next_update_pins");
    assert!(boot::PINNED_DETAILS.contains(&boot::NEXT_UPDATE_PINS));
    let mut x = exec(SecondSigner::Same, &[]);
    assert!(!x.warnings().contains(&code), "not checked yet");
    x.host.boot_finding = Some(pinned);
    assert_eq!(x.check_boot(), Err(pinned));
    assert!(x.warnings().contains(&code));
    // Gate 1 at V1 makes it a hand-off.
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![])),
        [pinned.code, boot::NEXT_UPDATE_PINS]
    );
    assert!(x.warnings().contains(&code));
    for other in [
        Some(BootFinding {
            code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
            detail: "cmdline",
        }),
        Some(BootFinding {
            code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            detail: boot::NEXT_UPDATE_PINS,
        }),
        None,
    ] {
        x.host.boot_finding = other;
        let _ = x.check_boot();
        assert!(!x.warnings().contains(&code), "{other:?}");
    }
}

/// A package not installed yet that the update pulls in, on a host that
/// passes the boot check: a hand-off at V1, by the host's own resolution,
/// with the package and the version to be installed, gate 1's code as
/// its cause, and nothing to approve.
#[test]
fn a_new_package_pulled_in_is_a_hand_off_at_v1() {
    let k = Key::new(1);
    let mut x = tweaked(&k, Some(change("libnew1", None)), &[]);
    let p = procedure("pp-1", vec![]);
    assert_eq!(
        handed_off(&mut x, &p),
        [boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST]
    );
    let h = &x.hand_offs[0];
    assert_eq!(h.reasons, [ho::NEW_PACKAGE_UNVERIFIED]);
    assert_eq!(
        h.new_packages,
        [NewPackage {
            name: "libnew1".into(),
            version: "2".into(),
        }]
    );
    assert!(h.outside_scope.is_empty());
    assert_eq!(x.take_boot_refusal(), None, "nothing refused");
    assert_eq!(x.show("pp-1").unwrap_err(), no(ho::HAND_OFF_NOT_APPROVABLE));
    // What is handed out: the bytes received, and the list.
    let f = x.hand_off("pp-1").unwrap();
    assert_eq!(f.plan.as_bytes(), p.as_slice());
    assert_eq!(f.causes, [boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST]);
    assert_eq!(f.new_packages, h_new("libnew1", "2"));

    // A new kernel pulled in: also a boot part by its name.
    let mut x = tweaked(&k, Some(change("linux-image-6.8.0-49-generic", None)), &[]);
    let causes = handed_off(&mut x, &procedure("pp-1", vec![]));
    assert_eq!(
        causes,
        [
            boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST,
            boot::BOOT_OUTSIDE_SNAPSHOT
        ]
    );
    assert_eq!(x.hand_offs[0].outside_scope, [boot::KERNEL]);
}

fn h_new(name: &str, version: &str) -> Vec<NewPackage> {
    vec![NewPackage {
        name: name.into(),
        version: version.into(),
    }]
}

/// The same plan on a host that does not pass the boot check: a
/// hand-off for the host, as before, and nothing resolved at V1.
#[test]
fn a_new_package_pulled_in_on_a_host_that_fails_the_boot_check_is_as_before() {
    let k = Key::new(1);
    let f = BootFinding {
        code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
        detail: "bios",
    };
    let mut x = tweaked(&k, Some(change("libnew1", None)), &[]);
    x.host.boot_finding = Some(f);
    assert_eq!(handed_off(&mut x, &procedure("pp-1", vec![])), [f.code]);
    assert_eq!(x.hand_offs[0].reasons, [ho::RESTORE_POINT_UNAVAILABLE]);
    assert!(x.hand_offs[0].new_packages.is_empty());
}

/// An update that changes installed packages only, pulled-in ones
/// included: waits for approval and runs, as before.
#[test]
fn an_upgrade_of_installed_packages_only_is_unaffected() {
    let k = Key::new(1);
    let mut x = tweaked(&k, Some(change("libfoo1", Some("1"))), &[]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert!(x.hand_offs.is_empty());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
}

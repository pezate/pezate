// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The placement rule on fake mountinfo, fstab and `st_dev` values.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use pezate_exec::{placement_code, PLACEMENT_DETAILS, PLACEMENT_UNKNOWN_DETAILS};

pub(crate) const UUID: &str = "5e7e0000-0000-4000-8000-000000000001";
const EXT4_UUID: &str = "0e470000-0000-4000-8000-000000000003";
const ROOT: &str =
    "28 1 0:26 / / rw,relatime shared:1 - btrfs /dev/vda2 rw,space_cache=v2,subvolid=5,subvol=/\n";
/// `ProtectSystem=strict`: `/` again, read-only, on itself.
const ROOT_RO: &str =
    "61 28 0:26 / / ro,relatime shared:1 - btrfs /dev/vda2 rw,space_cache=v2,subvolid=5,subvol=/\n";
const PROC: &str = "23 28 0:22 / /proc rw,nosuid shared:13 - proc proc rw\n";

/// The VM trial's setup (form A): three subvolumes mounted by fstab.
pub(crate) const TRIAL_MOUNTS: &str = "\
70 28 0:26 /swap /swap rw,relatime shared:40 - btrfs /dev/vda2 rw,space_cache=v2,subvolid=258,subvol=/swap
71 28 0:26 /@var-log /var/log rw,relatime shared:41 - btrfs /dev/vda2 rw,space_cache=v2,subvolid=259,subvol=/@var-log
72 71 0:26 /@pezate-exec /var/lib/pezate-exec rw,relatime shared:42 - btrfs /dev/vda2 rw,space_cache=v2,subvolid=260,subvol=/@pezate-exec
";
/// systemd's `ReadWritePaths=` binds in the executor's namespace.
const SANDBOX_BINDS: &str = "\
90 72 0:26 /@pezate-exec /var/lib/pezate-exec rw,relatime shared:42 - btrfs /dev/vda2 rw,space_cache=v2,subvolid=260,subvol=/@pezate-exec
91 71 0:26 /@var-log/pezate-exec /var/log/pezate-exec rw,relatime shared:41 - btrfs /dev/vda2 rw,space_cache=v2,subvolid=259,subvol=/@var-log
";

pub(crate) fn trial_fstab() -> String {
    format!(
        "UUID={UUID} / btrfs defaults 0 1\n\
         UUID={UUID} /swap btrfs subvol=/swap 0 0\n\
         UUID={UUID} /var/log btrfs subvol=@var-log 0 0\n\
         UUID={UUID} /var/lib/pezate-exec btrfs subvol=@pezate-exec 0 0\n\
         /swap/swapfile none swap sw 0 0\n"
    )
}

pub(crate) fn trial_mountinfo() -> String {
    format!("{PROC}{ROOT}{ROOT_RO}{TRIAL_MOUNTS}")
}

/// The names of the test's file systems.
pub(crate) fn ids(m: &Mount) -> Option<DeviceIds> {
    match m.source.as_str() {
        "/dev/vda2" => Some(DeviceIds {
            uuid: Some(UUID.into()),
            label: Some("root".into()),
        }),
        "/dev/vdb1" => Some(DeviceIds {
            uuid: Some(EXT4_UUID.into()),
            label: Some("data".into()),
        }),
        _ => None,
    }
}

/// [`decide`] with `/` on device 1 and the path on `dev`.
fn run(path: &str, mounts: &str, fstab: Option<&str>, dev: u64) -> Result<(), &'static str> {
    let f = Facts {
        mountinfo: mounts.as_bytes(),
        fstab: fstab.map(str::as_bytes),
        root_dev: 1,
        path_dev: dev,
    };
    decide(path, &f, &ids)
}

const STATE: &str = "/var/lib/pezate-exec";
const LOG: &str = "/var/log/pezate-exec";

#[test]
fn the_vm_trial_setup_passes() {
    let fstab = trial_fstab();
    for mounts in [
        trial_mountinfo(),
        format!("{}{SANDBOX_BINDS}", trial_mountinfo()),
    ] {
        for p in [STATE, LOG, "/swap/swapfile", "/swap"] {
            assert_eq!(run(p, &mounts, Some(&fstab), 2), Ok(()), "{p}\n{mounts}");
        }
    }
}

#[test]
fn a_nested_subvolume_that_is_not_mounted_is_refused() {
    // Created with `btrfs subvolume create /var/lib/pezate-exec`: its own
    // `st_dev`, but no mount of its own (and only systemd's bind of it on
    // itself in the executor's namespace).
    let fstab = format!("UUID={UUID} / btrfs defaults 0 1\n");
    let bind = "90 61 0:26 /var/lib/pezate-exec /var/lib/pezate-exec rw - btrfs /dev/vda2 rw,subvolid=300,subvol=/var/lib/pezate-exec\n";
    let mounts = format!("{PROC}{ROOT}{ROOT_RO}");
    assert_eq!(
        run(STATE, &mounts, Some(&fstab), 2),
        Err(NOT_SEPARATELY_MOUNTED)
    );
    // systemd's bind shows the subvolume as a mount of its own; fstab
    // still does not mount it.
    let mounts = format!("{PROC}{ROOT}{ROOT_RO}{bind}");
    assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Err(NOT_IN_FSTAB));
    // A bind of a plain directory of `/` on itself is passed over.
    let plain = bind.replace(
        "subvolid=300,subvol=/var/lib/pezate-exec",
        "subvolid=5,subvol=/",
    );
    let mounts = format!("{PROC}{ROOT}{ROOT_RO}{plain}");
    assert_eq!(
        run(STATE, &mounts, Some(&fstab), 2),
        Err(NOT_SEPARATELY_MOUNTED)
    );
    // Listed in fstab does not help while it is not mounted.
    let fstab = trial_fstab();
    let mounts = format!("{PROC}{ROOT}");
    assert_eq!(
        run(STATE, &mounts, Some(&fstab), 2),
        Err(NOT_SEPARATELY_MOUNTED)
    );
}

#[test]
fn a_nested_subvolume_mounted_by_fstab_passes() {
    // The subvolume at its own place below `/` (form A), mounted by name.
    let mounts = format!(
        "{PROC}{ROOT}80 28 0:26 /var/lib/pezate-exec /var/lib/pezate-exec rw - btrfs /dev/vda2 rw,subvolid=300,subvol=/var/lib/pezate-exec\n"
    );
    for opts in [
        "subvol=/var/lib/pezate-exec",
        "subvol=var/lib/pezate-exec",
        "defaults,subvol=/var/lib/pezate-exec/",
        "subvolid=300",
        "subvol=/var/lib/pezate-exec,subvolid=300",
    ] {
        let fstab = format!(
            "UUID={UUID} / btrfs defaults 0 1\nUUID={UUID} /var/lib/pezate-exec btrfs {opts} 0 0\n"
        );
        assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Ok(()), "{opts}");
    }
    // The device by its path or quoted UUID.
    for spec in [
        "/dev/vda2".to_string(),
        format!("/dev/disk/by-uuid/{UUID}"),
        format!("UUID=\"{UUID}\""),
        UUID.to_ascii_uppercase().replace("5E7E", "UUID=5E7E"),
        "LABEL=root".into(),
    ] {
        let fstab = format!("{spec} /var/lib/pezate-exec btrfs subvolid=300 0 0\n");
        assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Ok(()), "{spec}");
    }
}

#[test]
fn an_fstab_line_that_does_not_match_is_refused() {
    let mounts = trial_mountinfo();
    let line = |l: &str| format!("UUID={UUID} / btrfs defaults 0 1\n{l}\n");
    for (l, want) in [
        // Another subvolume, by name or by ID.
        (
            format!("UUID={UUID} /var/lib/pezate-exec btrfs subvol=@other 0 0"),
            FSTAB_MISMATCH,
        ),
        (
            format!("UUID={UUID} /var/lib/pezate-exec btrfs subvolid=261 0 0"),
            FSTAB_MISMATCH,
        ),
        (
            format!("UUID={UUID} /var/lib/pezate-exec btrfs subvol=@pezate-exec,subvolid=261 0 0"),
            FSTAB_MISMATCH,
        ),
        (
            format!("UUID={UUID} /var/lib/pezate-exec btrfs subvol=@pezate-exec,subvol=@x 0 0"),
            FSTAB_MISMATCH,
        ),
        // No subvolume: the default one, which the rollback switches.
        (
            format!("UUID={UUID} /var/lib/pezate-exec btrfs defaults 0 0"),
            FSTAB_SUBVOL_MISSING,
        ),
        // Another device, another type.
        (
            "UUID=11111111-2222-3333-4444-555555555555 /var/lib/pezate-exec btrfs subvol=@pezate-exec 0 0".into(),
            FSTAB_MISMATCH,
        ),
        (
            "/dev/vdc1 /var/lib/pezate-exec btrfs subvol=@pezate-exec 0 0".into(),
            FSTAB_MISMATCH,
        ),
        (
            "LABEL=other /var/lib/pezate-exec btrfs subvol=@pezate-exec 0 0".into(),
            FSTAB_MISMATCH,
        ),
        (
            format!("UUID={UUID} /var/lib/pezate-exec ext4 defaults 0 0"),
            FSTAB_MISMATCH,
        ),
        // A form whose device is not told.
        (
            "PARTUUID=abcd-01 /var/lib/pezate-exec btrfs subvol=@pezate-exec 0 0".into(),
            FSTAB_DEVICE_UNCHECKED,
        ),
        // Not listed.
        (
            format!("UUID={UUID} /var/lib/pezate btrfs subvol=@pezate-exec 0 0"),
            NOT_IN_FSTAB,
        ),
    ] {
        assert_eq!(
            run(STATE, &mounts, Some(&line(&l)), 2),
            Err(want),
            "{l}"
        );
    }
    // Two lines for the mount point.
    let two = format!(
        "{}UUID={UUID} /var/lib/pezate-exec btrfs subvol=@pezate-exec 0 0\n",
        trial_fstab()
    );
    assert_eq!(run(STATE, &mounts, Some(&two), 2), Err(FSTAB_MISMATCH));
    // The names of the file system could not be read.
    let f = trial_fstab();
    let facts = Facts {
        mountinfo: mounts.as_bytes(),
        fstab: Some(f.as_bytes()),
        root_dev: 1,
        path_dev: 2,
    };
    assert_eq!(
        decide(STATE, &facts, &|_| None),
        Err(FSTAB_DEVICE_UNCHECKED)
    );
}

#[test]
fn an_fstab_line_with_noauto_is_refused() {
    // Mounted by hand now, not at the boot after the rollback.
    let mounts = trial_mountinfo();
    for opts in [
        "subvol=@pezate-exec,noauto",
        "noauto,subvol=@pezate-exec",
        "defaults,noauto,nofail,subvol=@pezate-exec",
    ] {
        let fstab = trial_fstab().replace("subvol=@pezate-exec 0", &format!("{opts} 0"));
        assert_eq!(
            run(STATE, &mounts, Some(&fstab), 2),
            Err(FSTAB_NOAUTO),
            "{opts}"
        );
    }
    // The log directory too, and on ext4.
    let fstab = trial_fstab().replace("subvol=@var-log 0", "subvol=@var-log,noauto 0");
    assert_eq!(run(LOG, &mounts, Some(&fstab), 2), Err(FSTAB_NOAUTO));
    let ext4 = format!(
        "{PROC}{ROOT}80 28 252:17 / /var/lib/pezate-exec rw,relatime - ext4 /dev/vdb1 rw\n"
    );
    let fstab = "/dev/vdb1 /var/lib/pezate-exec ext4 defaults,noauto 0 2\n";
    assert_eq!(run(STATE, &ext4, Some(fstab), 2), Err(FSTAB_NOAUTO));
    // `nofail` still mounts it at boot; a word that only contains
    // `noauto` is not it.
    for opts in [
        "subvol=@pezate-exec,nofail",
        "subvol=@pezate-exec,x-noauto",
        "subvol=@pezate-exec,x-systemd.automount-timeout=5",
    ] {
        let fstab = trial_fstab().replace("subvol=@pezate-exec 0", &format!("{opts} 0"));
        assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Ok(()), "{opts}");
    }
    assert_eq!(
        placement_code(FSTAB_NOAUTO),
        pezate_exec::STATE_INSIDE_SNAPSHOT
    );
}

#[test]
fn an_fstab_line_with_automount_is_refused() {
    // Mounted on first access only, with or without noauto; with both,
    // automount is the answer whatever the order.
    let mounts = trial_mountinfo();
    for opts in [
        "subvol=@pezate-exec,x-systemd.automount",
        "x-systemd.automount,subvol=@pezate-exec",
        "subvol=@pezate-exec,nofail,x-systemd.automount",
        "subvol=@pezate-exec,noauto,x-systemd.automount",
        "x-systemd.automount,noauto,subvol=@pezate-exec",
        // With a value: the same option.
        "subvol=@pezate-exec,x-systemd.automount=yes",
        "x-systemd.automount=,subvol=@pezate-exec",
        "subvol=@pezate-exec,x-systemd.automount-timeout=5,x-systemd.automount",
        "subvol=@pezate-exec,comment=systemd.automount=1",
    ] {
        let fstab = trial_fstab().replace("subvol=@pezate-exec 0", &format!("{opts} 0"));
        assert_eq!(
            run(STATE, &mounts, Some(&fstab), 2),
            Err(FSTAB_AUTOMOUNT),
            "{opts}"
        );
    }
    let ext4 = format!(
        "{PROC}{ROOT}80 28 252:17 / /var/lib/pezate-exec rw,relatime - ext4 /dev/vdb1 rw\n"
    );
    for opts in ["defaults,x-systemd.automount", "noauto,x-systemd.automount"] {
        let fstab = format!("/dev/vdb1 /var/lib/pezate-exec ext4 {opts} 0 2\n");
        assert_eq!(
            run(STATE, &ext4, Some(&fstab), 2),
            Err(FSTAB_AUTOMOUNT),
            "{opts}"
        );
    }
    // The old spelling, treated the same (unverified that systemd still
    // honours it: the closed side).
    for opts in [
        "subvol=@pezate-exec,comment=systemd.automount",
        "comment=systemd.automount,noauto,subvol=@pezate-exec",
    ] {
        let fstab = trial_fstab().replace("subvol=@pezate-exec 0", &format!("{opts} 0"));
        assert_eq!(
            run(STATE, &mounts, Some(&fstab), 2),
            Err(FSTAB_AUTOMOUNT),
            "{opts}"
        );
    }
    // Only the whole name: a longer one is another option (the timeout
    // alone does not refuse), and other comments are not it.
    for opts in [
        "subvol=@pezate-exec,comment=systemd.automountx",
        "subvol=@pezate-exec,x-systemd.automount-timeout=5",
        "subvol=@pezate-exec,x-systemd.automountx=1",
        "subvol=@pezate-exec,x-systemd.automoun",
    ] {
        let fstab = trial_fstab().replace("subvol=@pezate-exec 0", &format!("{opts} 0"));
        assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Ok(()), "{opts}");
    }
    // A placement detail like noauto: the state would be in the snapshot.
    assert!(PLACEMENT_DETAILS.contains(&FSTAB_AUTOMOUNT));
    assert!(!PLACEMENT_UNKNOWN_DETAILS.contains(&FSTAB_AUTOMOUNT));
    assert_eq!(placement_code(FSTAB_AUTOMOUNT), "state_inside_snapshot");
}

#[test]
fn a_mount_covered_by_a_later_one_is_refused() {
    let fstab = trial_fstab();
    // Something mounted later on a parent of the path hides the holder.
    for later in [
        "95 28 0:50 / /var/lib rw - tmpfs tmpfs rw\n",
        "95 28 0:26 /@other /var rw - btrfs /dev/vda2 rw,subvolid=270,subvol=/@other\n",
        // On the mount point itself, not a bind of the holder.
        "95 72 0:26 /@other /var/lib/pezate-exec rw - btrfs /dev/vda2 rw,subvolid=270,subvol=/@other\n",
        // On `/` itself, after the holder.
        "95 28 0:26 / / rw - btrfs /dev/vda2 rw,subvolid=5,subvol=/\n",
    ] {
        let mounts = format!("{}{later}", trial_mountinfo());
        let got = run(STATE, &mounts, Some(&fstab), 2);
        if later.contains(" /var/lib/pezate-exec ") {
            // The longest mount point is then the later mount, of another
            // subvolume than fstab names.
            assert_eq!(got, Err(FSTAB_MISMATCH), "{later}");
        } else {
            assert_eq!(got, Err(MOUNT_COVERED), "{later}");
        }
    }
    // A later mount elsewhere, or on a path below, does not hide it.
    for later in [
        "95 28 0:50 / /srv rw - tmpfs tmpfs rw\n",
        "95 72 0:50 / /var/lib/pezate-exec/sub rw - tmpfs tmpfs rw\n",
    ] {
        let mounts = format!("{}{later}", trial_mountinfo());
        assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Ok(()), "{later}");
    }
    // The swap path is covered by a later `/swap` of tmpfs: the longest
    // point is then the tmpfs.
    let mounts = format!(
        "{}95 28 0:50 / /swap rw - tmpfs tmpfs rw\n",
        trial_mountinfo()
    );
    assert_eq!(
        run("/swap/swapfile", &mounts, Some(&fstab), 2),
        Err(FS_TYPE_NOT_ALLOWED)
    );
    assert_eq!(
        placement_code(MOUNT_COVERED),
        pezate_exec::STATE_INSIDE_SNAPSHOT
    );
}

#[test]
fn an_ext4_device_passes() {
    let mounts = format!(
        "{PROC}{ROOT}80 28 252:17 / /var/lib/pezate-exec rw,relatime - ext4 /dev/vdb1 rw\n"
    );
    for spec in [
        format!("UUID={EXT4_UUID}"),
        "/dev/vdb1".into(),
        "LABEL=data".into(),
    ] {
        let fstab = format!(
            "UUID={UUID} / btrfs defaults 0 1\n{spec} /var/lib/pezate-exec ext4 defaults 0 2\n"
        );
        assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Ok(()), "{spec}");
        // Below its mount point too.
        assert_eq!(
            run("/var/lib/pezate-exec/sub", &mounts, Some(&fstab), 2),
            Ok(())
        );
    }
    let fstab = format!("UUID={UUID} /var/lib/pezate-exec ext4 defaults 0 2\n");
    assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Err(FSTAB_MISMATCH));
    // The same as `/` by `st_dev` is refused whatever the table says.
    let fstab = format!("UUID={EXT4_UUID} /var/lib/pezate-exec ext4 defaults 0 2\n");
    assert_eq!(run(STATE, &mounts, Some(&fstab), 1), Err(SAME_SUBVOLUME));
    // XFS too.
    let xfs = mounts.replace(" ext4 ", " xfs ");
    let fstab = "/dev/vdb1 /var/lib/pezate-exec xfs defaults 0 2\n".to_string();
    assert_eq!(run(STATE, &xfs, Some(&fstab), 2), Ok(()));
}

#[test]
fn memory_network_and_stacked_file_systems_are_refused() {
    for (line, want) in [
        (
            "80 28 0:40 / /var/lib/pezate-exec rw - tmpfs tmpfs rw\n",
            FS_TYPE_NOT_ALLOWED,
        ),
        (
            "80 28 0:40 / /var/lib/pezate-exec rw - ramfs ramfs rw\n",
            FS_TYPE_NOT_ALLOWED,
        ),
        (
            "80 28 0:41 /x /var/lib/pezate-exec rw - nfs4 server:/x rw\n",
            FS_TYPE_NOT_ALLOWED,
        ),
        (
            "80 28 0:41 /x /var/lib/pezate-exec rw - nfs server:/x rw\n",
            FS_TYPE_NOT_ALLOWED,
        ),
        (
            "80 28 0:42 / /var/lib/pezate-exec rw - cifs //server/x rw\n",
            FS_TYPE_NOT_ALLOWED,
        ),
        (
            "80 28 0:43 / /var/lib/pezate-exec rw - overlay overlay rw\n",
            FS_TYPE_NOT_ALLOWED,
        ),
        (
            "80 28 0:44 / /var/lib/pezate-exec rw - fuse.sshfs h:/x rw\n",
            FS_TYPE_NOT_ALLOWED,
        ),
        (
            "80 28 0:45 / /var/lib/pezate-exec rw - 9p tag rw\n",
            FS_TYPE_NOT_ALLOWED,
        ),
        (
            "80 28 0:46 / /var/lib/pezate-exec rw - zfs pool/x rw\n",
            FS_TYPE_NOT_ALLOWED,
        ),
        (
            "80 28 0:47 / /var/lib/pezate-exec rw - ext4 server:/x rw\n",
            NOT_BLOCK_DEVICE,
        ),
    ] {
        let mounts = format!("{PROC}{ROOT}{line}");
        let fstab = format!(
            "{} /var/lib/pezate-exec {} defaults 0 0\n",
            line.split(' ').nth(8).unwrap(),
            line.split(' ').nth(7).unwrap()
        );
        assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Err(want), "{line}");
    }
}

#[test]
fn a_bind_of_a_directory_of_the_root_is_refused() {
    // `/srv/x /var/lib/pezate-exec none bind 0 0`: the same subvolume as
    // `/`, with the same `st_dev`.
    let mounts = format!(
        "{PROC}{ROOT}80 28 0:26 /srv/x /var/lib/pezate-exec rw - btrfs /dev/vda2 rw,subvolid=5,subvol=/\n"
    );
    let fstab =
        format!("UUID={UUID} / btrfs defaults 0 1\n/srv/x /var/lib/pezate-exec none bind 0 0\n");
    assert_eq!(run(STATE, &mounts, Some(&fstab), 1), Err(SAME_SUBVOLUME));
    // Even if `st_dev` were read wrong, mountinfo's subvolume is `/`'s.
    assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Err(SAME_SUBVOLUME));
    // A bind of `/` itself.
    let mounts =
        format!("{PROC}{ROOT}80 28 0:26 / /var/lib/pezate-exec rw - btrfs /dev/vda2 rw,subvol=/\n");
    assert_eq!(run(STATE, &mounts, Some(&fstab), 2), Err(SAME_SUBVOLUME));
}

#[test]
fn an_unreadable_fstab_or_mountinfo_is_refused() {
    let mounts = trial_mountinfo();
    assert_eq!(run(STATE, &mounts, None, 2), Err(PLACE_FSTAB_UNREADABLE));
    for bad in [
        "UUID=x /var/lib/pezate-exec\n".to_string(),
        "UUID=x /var/lib/pezate-exec btrfs subvol=@pezate-exec 0 0 extra\n".into(),
        format!("{}\u{1}\n", trial_fstab()),
        "#".repeat(bootcfg::MAX_FSTAB + 1),
    ] {
        assert_eq!(
            run(STATE, &mounts, Some(&bad), 2),
            Err(PLACE_FSTAB_UNREADABLE),
            "{bad:.40}"
        );
    }
    let fstab = trial_fstab();
    for bad in [
        String::new(),
        "garbage\n".into(),
        trial_mountinfo().trim_end().to_string(),
        // No `/`, or `/` not btrfs.
        TRIAL_MOUNTS.to_string(),
        "28 1 252:1 / / rw - ext4 /dev/vda2 rw\n".into(),
    ] {
        assert_eq!(
            run(STATE, &bad, Some(&fstab), 2),
            Err(PLACE_MOUNTINFO_UNREADABLE),
            "{bad}"
        );
    }
}

#[test]
fn the_stock_server_state_is_refused() {
    let img = &crate::bootcfg_images::UB24_SERVER;
    let f = Facts {
        mountinfo: img.mountinfo,
        fstab: Some(img.fstab),
        root_dev: 1,
        path_dev: 1,
    };
    for p in [STATE, LOG, "/swap.img"] {
        assert_eq!(decide(p, &f, &ids), Err(NOT_SEPARATELY_MOUNTED), "{p}");
    }
}

#[test]
fn a_root_that_is_not_btrfs_keeps_the_old_answer() {
    // The test's temporary directory, with no mountinfo or fstab below it:
    // where its file system is not btrfs, the rule does not apply.
    let root = std::env::temp_dir().join(format!("pezate-place-{}", std::process::id()));
    std::fs::create_dir_all(root.join("var/lib/pezate-exec")).unwrap();
    let fd = bootfiles::open_root(&root).unwrap();
    let btrfs = bootfiles::place(&fd).unwrap().fs_type == u64::from(crate::fs::BTRFS_SUPER_MAGIC);
    let got = measure_dir(&root, STATE, 0);
    let missing = measure_dir(&root, "/none", 0);
    std::fs::remove_dir_all(&root).unwrap();
    if btrfs {
        assert_eq!(got, Err(PLACE_MOUNTINFO_UNREADABLE));
        assert_eq!(missing, Err(PLACE_MISSING));
    } else {
        assert_eq!(got, Ok(()));
        assert_eq!(missing, Ok(()));
    }
}

#[test]
fn the_details_are_listed_once_and_coded() {
    for (i, d) in PLACEMENT_DETAILS
        .iter()
        .chain(PLACEMENT_UNKNOWN_DETAILS)
        .enumerate()
    {
        assert!(
            d.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
            "{d}"
        );
        let all: Vec<&&str> = PLACEMENT_DETAILS
            .iter()
            .chain(PLACEMENT_UNKNOWN_DETAILS)
            .collect();
        assert!(!all[..i].contains(&d), "{d}");
    }
    for d in PLACEMENT_DETAILS {
        assert_eq!(placement_code(d), pezate_exec::STATE_INSIDE_SNAPSHOT);
    }
    for d in PLACEMENT_UNKNOWN_DETAILS {
        assert_eq!(placement_code(d), pezate_exec::STATE_LOCATION_UNKNOWN);
    }
    assert_eq!(placement_code("other"), pezate_exec::STATE_LOCATION_UNKNOWN);
}

/// systemd's automount point, not used yet: mountinfo shows only the
/// `autofs` mount. With an automount line in fstab the answer is the
/// cause, FSTAB_AUTOMOUNT; without one, or with fstab unreadable, the
/// type is not allowed.
#[test]
fn an_automount_point_not_used_yet_is_fstab_automount() {
    let autofs = "\
95 72 0:60 / /var/lib/pezate-exec rw,relatime shared:50 - autofs systemd-1 rw,fd=50,pgrp=1,timeout=0,minproto=5,maxproto=5,direct,pipe_ino=1234
";
    // Instead of the real mount: only the automount point.
    let mounts: String = trial_mountinfo()
        .lines()
        .filter(|l| !l.contains(" /var/lib/pezate-exec "))
        .map(|l| format!("{l}\n"))
        .chain(std::iter::once(autofs.replace("95 72", "95 71")))
        .collect();
    for opts in [
        "subvol=@pezate-exec,x-systemd.automount",
        "x-systemd.automount,noauto,subvol=@pezate-exec",
        "subvol=@pezate-exec,comment=systemd.automount",
    ] {
        let fstab = trial_fstab().replace("subvol=@pezate-exec 0", &format!("{opts} 0"));
        assert_eq!(
            run(STATE, &mounts, Some(&fstab), 2),
            Err(FSTAB_AUTOMOUNT),
            "{opts}"
        );
    }
    // No automount line for it: autofs is not an allowed type.
    assert_eq!(
        run(STATE, &mounts, Some(&trial_fstab()), 2),
        Err(FS_TYPE_NOT_ALLOWED)
    );
    // An automount line for another point says nothing here.
    let other = trial_fstab().replace("subvol=@var-log 0", "subvol=@var-log,x-systemd.automount 0");
    assert_eq!(
        run(STATE, &mounts, Some(&other), 2),
        Err(FS_TYPE_NOT_ALLOWED)
    );
    // fstab unreadable or not of the expected form: still refused.
    assert_eq!(run(STATE, &mounts, None, 2), Err(FS_TYPE_NOT_ALLOWED));
    assert_eq!(
        run(STATE, &mounts, Some("not an fstab line\n"), 2),
        Err(FS_TYPE_NOT_ALLOWED)
    );
    // Used once: the real mount is on top of the automount point, and the
    // fstab line still gives FSTAB_AUTOMOUNT.
    let used = format!(
        "{mounts}96 95 0:26 /@pezate-exec /var/lib/pezate-exec rw,relatime shared:42 - btrfs /dev/vda2 rw,space_cache=v2,subvolid=260,subvol=/@pezate-exec\n"
    );
    let fstab = trial_fstab().replace(
        "subvol=@pezate-exec 0",
        "subvol=@pezate-exec,x-systemd.automount 0",
    );
    assert_eq!(run(STATE, &used, Some(&fstab), 2), Err(FSTAB_AUTOMOUNT));
}

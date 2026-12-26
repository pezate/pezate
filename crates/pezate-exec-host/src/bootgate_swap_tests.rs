// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Gate 1's step 6: an active swap file in the subvolume of `/`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

use super::*;
use crate::bootcfg::UNKNOWN;
use crate::bootgate::tests::{form_a, Tree};
use pezate_exec::boot::{
    SWAPFILE_FSTAB_MISMATCH, SWAPFILE_FS_TYPE_NOT_ALLOWED, SWAPFILE_IN_ROOT, SWAPFILE_NOT_IN_FSTAB,
    SWAPFILE_NOT_SEPARATELY_MOUNTED, SWAPS_UNREADABLE, SWAP_DETAILS, SWAP_UNCHECKED,
};

const HEADER: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
/// Stock Ubuntu 24.04 server's swap.
const SWAP_IMG: &str = "/swap.img                               file\t\t2097148\t\t0\t\t-2\n";

fn put(t: &Tree, rel: &str, bytes: impl AsRef<[u8]>) {
    let p = t.root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn check(t: &Tree) -> Result<(), (&'static str, &'static str)> {
    let owner = std::fs::metadata("/proc/self").unwrap().uid();
    gate1(&t.root, owner).map_err(|f| (f.code, f.detail))
}

/// Clears [`MISSING_SWAPS_ARE_NONE`] for one test and sets it again after.
struct Strict;

impl Strict {
    fn new() -> Strict {
        MISSING_SWAPS_ARE_NONE.with(|f| f.set(false));
        Strict
    }
}

impl Drop for Strict {
    fn drop(&mut self) {
        MISSING_SWAPS_ARE_NONE.with(|f| f.set(true));
    }
}

#[test]
fn a_swap_file_in_root_refuses() {
    let t = form_a("swap-root");
    put(&t, "swap.img", "");
    put(&t, "proc/swaps", format!("{HEADER}{SWAP_IMG}"));
    assert_eq!(check(&t), Err((UNKNOWN, SWAPFILE_IN_ROOT)));
    // In a directory of the same subvolume too.
    let t = form_a("swap-dir");
    put(&t, "var/swap/file", "");
    put(
        &t,
        "proc/swaps",
        format!("{HEADER}/var/swap/file file 1024 0 -2\n"),
    );
    assert_eq!(check(&t), Err((UNKNOWN, SWAPFILE_IN_ROOT)));
}

#[test]
fn no_swap_or_a_partition_passes() {
    let _strict = Strict::new();
    let t = form_a("swap-none");
    put(&t, "proc/swaps", HEADER);
    assert_eq!(check(&t), Ok(()));
    put(
        &t,
        "proc/swaps",
        format!("{HEADER}/dev/vda3                               partition\t8388604\t\t0\t\t-2\n"),
    );
    assert_eq!(check(&t), Ok(()));
}

#[test]
fn the_decision_compares_device_numbers() {
    // A nested subvolume (`/swap`) has a device number of its own.
    assert!(swap_in_root(0x1a, 0x1a));
    assert!(!swap_in_root(0x2b, 0x1a));
}

#[test]
fn a_swap_file_on_another_device_is_placed() {
    // A real mount below the root: the root is `/dev` (devtmpfs) and the
    // swap file lives in `/dev/shm` (tmpfs), so its `st_dev` differs.
    // tmpfs is no place for it. Skipped where that does not hold.
    let dev = Path::new("/dev");
    let shm = Path::new("/dev/shm");
    let name = format!("pezate-swap-test-{}", std::process::id());
    let file = shm.join(&name);
    let (Ok(a), Ok(b)) = (std::fs::metadata(dev), std::fs::metadata(shm)) else {
        return;
    };
    if a.dev() == b.dev() || std::fs::write(&file, "").is_err() {
        return;
    }
    let t = form_a("swap-other");
    put(
        &t,
        "proc/swaps",
        format!("{HEADER}/shm/{name} file 1024 0 -2\n"),
    );
    let mounts = format!(
        "{}{}",
        crate::placement::tests::trial_mountinfo(),
        "80 28 0:40 / /shm rw - tmpfs tmpfs rw\n"
    );
    let fstab = crate::placement::tests::trial_fstab();
    let fd = bootfiles::open_root(dev).unwrap();
    let root_dev = bootfiles::place(&fd).unwrap().dev;
    let got = check_swaps(&t.root, &fd, root_dev, mounts.as_bytes(), fstab.as_bytes())
        .map_err(|f| f.detail);
    // The same file with the root on its own device refuses.
    let shm_fd = bootfiles::open_root(shm).unwrap();
    let shm_dev = bootfiles::place(&shm_fd).unwrap().dev;
    put(
        &t,
        "proc/swaps",
        format!("{HEADER}/{name} file 1024 0 -2\n"),
    );
    let same = check_swaps(
        &t.root,
        &shm_fd,
        shm_dev,
        mounts.as_bytes(),
        fstab.as_bytes(),
    )
    .map_err(|f| f.detail);
    let _ = std::fs::remove_file(&file);
    assert_eq!(got, Err(SWAPFILE_FS_TYPE_NOT_ALLOWED));
    assert_eq!(same, Err(SWAPFILE_IN_ROOT));
}

/// Step 6 on fake `st_dev` values: `/` is 1, `/swap/swapfile` is 2.
fn place_swap(mounts: &str, fstab: &str) -> Result<(), &'static str> {
    let s = Swaps {
        root_dev: 1,
        mountinfo: mounts.as_bytes(),
        fstab: fstab.as_bytes(),
    };
    let dev_of = |rel: &str| Ok((rel == "swap/swapfile").then_some(2));
    s.check(
        format!("{HEADER}/swap/swapfile file 1024 0 -2\n").as_bytes(),
        &dev_of,
        &crate::placement::tests::ids,
    )
    .map_err(|f| {
        assert_eq!(f.code, UNKNOWN);
        f.detail
    })
}

#[test]
fn a_swap_file_in_a_mounted_swap_subvolume_listed_in_fstab_passes() {
    use crate::placement::tests::{trial_fstab, trial_mountinfo};
    assert_eq!(place_swap(&trial_mountinfo(), &trial_fstab()), Ok(()));
}

#[test]
fn a_swap_subvolume_not_mounted_by_fstab_refuses() {
    use crate::placement::tests::{trial_fstab, trial_mountinfo, UUID};
    // Not in fstab.
    let fstab: String = trial_fstab()
        .lines()
        .filter(|l| !l.contains(" /swap btrfs "))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(
        place_swap(&trial_mountinfo(), &fstab),
        Err(SWAPFILE_NOT_IN_FSTAB)
    );
    // In fstab with `noauto`: mounted by hand, not at the next boot.
    let noauto = trial_fstab().replace("subvol=/swap 0", "subvol=/swap,noauto 0");
    assert_eq!(
        place_swap(&trial_mountinfo(), &noauto),
        Err(pezate_exec::boot::SWAPFILE_FSTAB_NOAUTO)
    );
    // With `x-systemd.automount`, with or without `noauto`: mounted on
    // first access only.
    for opts in [
        "subvol=/swap,x-systemd.automount",
        "subvol=/swap,noauto,x-systemd.automount",
        "x-systemd.automount,noauto,subvol=/swap",
        "subvol=/swap,comment=systemd.automount",
    ] {
        let auto = trial_fstab().replace("subvol=/swap 0", &format!("{opts} 0"));
        assert_eq!(
            place_swap(&trial_mountinfo(), &auto),
            Err(pezate_exec::boot::SWAPFILE_FSTAB_AUTOMOUNT),
            "{opts}"
        );
    }
    let nofail = trial_fstab().replace("subvol=/swap 0", "subvol=/swap,nofail 0");
    assert_eq!(place_swap(&trial_mountinfo(), &nofail), Ok(()));
    // In fstab by another subvolume.
    let other = trial_fstab().replace("subvol=/swap", "subvol=/@swap");
    assert_eq!(
        place_swap(&trial_mountinfo(), &other),
        Err(SWAPFILE_FSTAB_MISMATCH)
    );
    // Created below `/` and not mounted: its own `st_dev` only.
    let only_root = trial_mountinfo()
        .lines()
        .filter(|l| !l.contains(" /swap "))
        .map(|l| format!("{l}\n"))
        .collect::<String>();
    assert_eq!(
        place_swap(&only_root, &trial_fstab()),
        Err(SWAPFILE_NOT_SEPARATELY_MOUNTED)
    );
    // An fstab that is not of gate 1's shape cannot place it.
    assert_eq!(
        place_swap(&trial_mountinfo(), &format!("UUID={UUID} /\n")),
        Err(SWAP_UNCHECKED)
    );
}

#[test]
fn unreadable_swaps_are_unknown() {
    let _strict = Strict::new();
    // Missing (no swap support, or hidden): unknown in production.
    let t = form_a("swap-missing");
    assert_eq!(check(&t), Err((UNKNOWN, SWAPS_UNREADABLE)));
    // A directory in its place cannot be read.
    std::fs::create_dir_all(t.root.join("proc/swaps")).unwrap();
    assert_eq!(check(&t), Err((UNKNOWN, SWAPS_UNREADABLE)));
    // Not the kernel's shape, a bad escape, or too large.
    for body in [
        "".to_string(),
        "/swap.img file 1 0 -2\n".to_string(),
        format!("{HEADER}/swap.img\n"),
        format!("{HEADER}/swap\\04.img file 1 0 -2\n"),
        format!("{HEADER}/swap\\999 file 1 0 -2\n"),
        format!("{HEADER}{}", "/dev/vda3 partition 1 0 -2\n".repeat(3000)),
    ] {
        let t = form_a("swap-bad");
        put(&t, "proc/swaps", &body);
        assert_eq!(check(&t), Err((UNKNOWN, SWAPS_UNREADABLE)), "{body:.60}");
    }
}

#[test]
fn a_swap_that_cannot_be_placed_is_unknown() {
    let t = form_a("swap-unchecked");
    put(&t, "swap.img", "");
    std::os::unix::fs::symlink("swap.img", t.root.join("link.img")).unwrap();
    std::fs::create_dir_all(t.root.join("swapdir")).unwrap();
    for line in [
        // Missing (deleted, or hidden by the sandbox).
        "/gone.img file 1 0 -2",
        "/swap.img\\040(deleted) file 1 0 -2",
        // A link, at the end or on the way.
        "/link.img file 1 0 -2",
        // Not a regular file.
        "/swapdir file 1 0 -2",
        // Not absolute, or the root itself.
        "swap.img file 1 0 -2",
        "/ file 1 0 -2",
        // A type the gate does not know.
        "/swap.img zram 1 0 -2",
    ] {
        put(&t, "proc/swaps", format!("{HEADER}{line}\n"));
        assert_eq!(check(&t), Err((UNKNOWN, SWAP_UNCHECKED)), "{line}");
    }
    // A link on the way to the file.
    put(&t, "real/swap.img", "");
    std::os::unix::fs::symlink("real", t.root.join("via")).unwrap();
    put(
        &t,
        "proc/swaps",
        format!("{HEADER}/via/swap.img file 1 0 -2\n"),
    );
    assert_eq!(check(&t), Err((UNKNOWN, SWAP_UNCHECKED)));
}

#[test]
fn escaped_paths_are_decoded() {
    assert_eq!(
        decode_swap_path(b"/my\\040swap\\011file\\134x").unwrap(),
        b"/my swap\tfile\\x"
    );
    assert!(decode_swap_path(b"/a\\").is_err());
    assert!(decode_swap_path(b"/a\\08").is_err());
    let t = form_a("swap-space");
    put(&t, "my swap/file", "");
    put(
        &t,
        "proc/swaps",
        format!("{HEADER}/my\\040swap/file file 1 0 -2\n"),
    );
    assert_eq!(check(&t), Err((UNKNOWN, SWAPFILE_IN_ROOT)));
    let swaps = parse_swaps(format!("{HEADER}/my\\040swap/file file 1 0 -2\n").as_bytes());
    assert_eq!(
        swaps,
        Ok(vec![Swap {
            path: b"/my swap/file".to_vec(),
            kind: SwapKind::File,
        }])
    );
}

#[test]
fn ub24_server_with_its_swap_img_refuses() {
    let img = &crate::bootcfg_images::UB24_SERVER;
    let t = form_a("swap-ub24-server");
    put(&t, "proc/self/mountinfo", img.mountinfo);
    put(&t, "proc/cmdline", img.cmdline);
    put(&t, "etc/fstab", img.fstab);
    put(&t, "etc/default/grub", img.default_grub);
    put(&t, "proc/swaps", HEADER);
    assert_eq!(check(&t), Ok(()));
    put(&t, "swap.img", "");
    put(
        &t,
        "proc/swaps",
        "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n/swap.img file 2097148 0 -2\n",
    );
    assert_eq!(check(&t), Err((UNKNOWN, SWAPFILE_IN_ROOT)));
}

#[test]
fn the_swap_details_are_listed_apart() {
    for d in SWAP_DETAILS {
        assert!(!pezate_exec::boot::UNKNOWN_DETAILS.contains(d), "{d}");
        assert!(!pezate_exec::boot::PINNED_DETAILS.contains(d), "{d}");
        assert!(!bootcfg::UNKNOWN_DETAILS.contains(d), "{d}");
    }
}

/// The swap subvolume's automount point not used yet (only the `autofs`
/// line): with an automount line in fstab, swapfile_fstab_automount, as
/// placement gives fstab_automount; else the type is not allowed.
#[test]
fn a_swap_automount_point_not_used_yet_is_swapfile_fstab_automount() {
    use crate::placement::tests::{trial_fstab, trial_mountinfo};
    let mounts: String = trial_mountinfo()
        .lines()
        .map(|l| {
            if l.contains(" /swap ") {
                "70 28 0:60 / /swap rw,relatime shared:50 - autofs systemd-1 rw,fd=50,pgrp=1,timeout=0,minproto=5,maxproto=5,direct".to_string()
            } else {
                l.to_string()
            }
        })
        .map(|l| format!("{l}\n"))
        .collect();
    let auto = trial_fstab().replace("subvol=/swap 0", "subvol=/swap,x-systemd.automount 0");
    assert_eq!(
        place_swap(&mounts, &auto),
        Err(pezate_exec::boot::SWAPFILE_FSTAB_AUTOMOUNT)
    );
    assert_eq!(
        place_swap(&mounts, &trial_fstab()),
        Err(SWAPFILE_FS_TYPE_NOT_ALLOWED)
    );
}

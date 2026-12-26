// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

use super::*;

/// The extent size of the recorded installs.
const EXT: u64 = 4 * MIB;

#[test]
fn base_is_a_fifth_between_two_and_sixteen_gib() {
    for (origin, want) in [
        (0, MIN_COW),
        (GIB, MIN_COW),
        (10 * GIB, MIN_COW),
        (10 * GIB + 1, MIN_COW),
        (15 * GIB, 3 * GIB),
        (18 * GIB, 3_865_470_566),
        (40 * GIB, 8 * GIB),
        (80 * GIB, MAX_COW),
        (80 * GIB + 5, MAX_COW),
        (100 * GIB, MAX_COW),
        (u64::MAX, MAX_COW),
    ] {
        assert_eq!(base_size(origin), want, "{origin}");
    }
}

/// The default LVM install of Ubuntu Server 24.04 on a 20 GiB disk:
/// a 10 GiB root LV, a 1.83 GiB /swap.img on it, 7.32 GiB free. The
/// swap file and the margin are 4113559552 bytes (3.83 GiB); rounded up
/// to 4 MiB extents that is 981 extents.
#[test]
fn ubuntu_default_install() {
    let root = 10_737_418_240;
    let swap = 1_966_075_904;
    let vg_free = 7_855_931_392;
    assert_eq!(swap + SWAP_MARGIN, 4_113_559_552);
    let cow = cow_size(root, swap, EXT).unwrap();
    assert_eq!(cow, 4_114_612_224);
    assert_eq!(cow, 981 * EXT);
    assert_eq!(cow / (GIB / 100), 383);
    assert_eq!(snapshot_size(root, swap, EXT, vg_free), Ok(cow));
    // With a byte-sized extent the size is the unrounded sum, and the
    // free space left after it is the recorded 3742371840 bytes.
    assert_eq!(cow_size(root, swap, 1), Ok(4_113_559_552));
    assert_eq!(vg_free - 4_113_559_552, 3_742_371_840);
    // Setup needs the state volumes too and still fits.
    assert!(setup_free_needed(cow) <= vg_free);
    assert_eq!(setup_free_needed(cow), cow + 512 * MIB + 896 * MIB);
    // After moving the swap file off the root LV the base size applies.
    assert_eq!(cow_size(root, 0, EXT), Ok(2 * GIB));
}

/// The other examples: a 2.83 GiB swap file, a 2 GiB swap file whose
/// size is not a whole extent, an 18 GiB root without swap on it, and a
/// 100 GiB root.
#[test]
fn other_installs() {
    let swap = 2_970_620 * 1024;
    let cow = cow_size(10 * GIB, swap, EXT).unwrap();
    assert_eq!(cow, (swap + 2 * GIB).div_ceil(EXT) * EXT);
    assert_eq!(cow / (GIB / 100), 483);

    assert_eq!(cow_size(10 * GIB, 2_147_479_552, EXT), Ok(4 * GIB));

    let cow = cow_size(18 * GIB, 0, EXT).unwrap();
    assert_eq!(cow, 922 * EXT);
    assert_eq!(cow / (GIB / 10), 36);

    assert_eq!(cow_size(100 * GIB, 0, EXT), Ok(16 * GIB));
    assert_eq!(cow_size(100 * GIB, 14 * GIB, EXT), Ok(16 * GIB));
    assert_eq!(cow_size(100 * GIB, 8 * GIB, EXT), Ok(16 * GIB));
    assert_eq!(cow_size(60 * GIB, 11 * GIB, EXT), Ok(13 * GIB));
    assert_eq!(cow_size(60 * GIB, GIB, EXT), Ok(12 * GIB));
}

#[test]
fn swap_above_the_cap_is_refused() {
    assert_eq!(cow_size(100 * GIB, 14 * GIB, EXT), Ok(MAX_COW));
    for swap in [14 * GIB + 1, 15 * GIB, 64 * GIB, u64::MAX - GIB, u64::MAX] {
        let err = cow_size(100 * GIB, swap, EXT).unwrap_err();
        assert_eq!(err, SpaceRefusal::SwapOnRoot, "{swap}");
        assert_eq!(err.code(), "insufficient_space");
        assert_eq!(err.detail(), Some("lvm_swap_on_root"));
        // The refusal does not depend on the free space.
        assert_eq!(snapshot_size(100 * GIB, swap, EXT, u64::MAX), Err(err));
    }
}

#[test]
fn the_reserve_stays_free() {
    let cow = 2 * GIB;
    assert_eq!(free_needed(cow), 2 * GIB + 512 * MIB);
    assert_eq!(snapshot_size(10 * GIB, 0, EXT, cow + VG_RESERVE), Ok(cow));
    let err = snapshot_size(10 * GIB, 0, EXT, cow + VG_RESERVE - 1).unwrap_err();
    assert_eq!(err, SpaceRefusal::VgFree);
    assert_eq!(err.code(), "insufficient_space");
    assert_eq!(err.detail(), Some("lvm_vg_free"));
    // A volume group without free space, as the Debian installer leaves.
    assert_eq!(
        snapshot_size(18 * GIB, 0, EXT, 0),
        Err(SpaceRefusal::VgFree)
    );
    assert_eq!(free_needed(u64::MAX), u64::MAX);
    assert_eq!(setup_free_needed(u64::MAX), u64::MAX);
}

#[test]
fn sizes_are_whole_extents_under_the_cap() {
    for extent in [1, 4096, MIB, EXT, 3 * MIB, 32 * MIB, 5 * GIB, MAX_COW] {
        for origin in [0, 10 * GIB, 33 * GIB, 500 * GIB] {
            for swap in [0, 1, GIB + 7, 3 * GIB] {
                let cow = cow_size(origin, swap, extent).unwrap();
                assert_eq!(cow % extent, 0, "{extent} {origin} {swap}");
                assert!(cow <= MAX_COW);
                let cap = MAX_COW / extent * extent;
                assert!(cow >= base_size(origin).min(cap).max(swap + SWAP_MARGIN));
            }
        }
    }
    // 5 GiB extents: 16 GiB rounds down to 15 GiB, which still holds
    // a need of up to 15 GiB and no more.
    assert_eq!(cow_size(500 * GIB, 13 * GIB, 5 * GIB), Ok(15 * GIB));
    assert_eq!(
        cow_size(500 * GIB, 13 * GIB + 1, 5 * GIB),
        Err(SpaceRefusal::SwapOnRoot)
    );
}

#[test]
fn impossible_extent_sizes_are_refused() {
    for extent in [0, MAX_COW + 1, u64::MAX] {
        let err = cow_size(10 * GIB, 0, extent).unwrap_err();
        assert_eq!(err, SpaceRefusal::ExtentSize);
        assert_eq!(err.code(), "lvm_report_invalid");
        assert_eq!(err.detail(), None);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The size of the snapshot and the free space taking it needs.
//!
//! The snapshot is thick: lvcreate(8) gives it a fixed size, and it
//! becomes invalid when writes to the origin fill it. Its size is
//! fixed in code and cannot be set larger or smaller:
//!
//! - the base is 20% of the origin, at least [`MIN_COW`] and at most
//!   [`MAX_COW`];
//! - swap files on the root LV are rewritten under memory pressure and
//!   each rewritten block costs snapshot space, so the snapshot is at
//!   least the sum of those swap files plus [`SWAP_MARGIN`];
//! - the result is rounded up to whole extents;
//! - more than [`MAX_COW`] is never taken: the request is refused;
//! - after taking it, [`VG_RESERVE`] must stay free in the volume group.

use crate::codes::{INSUFFICIENT_SPACE, LVM_SWAP_ON_ROOT, LVM_VG_FREE};

/// One mebibyte.
pub const MIB: u64 = 1024 * 1024;
/// One gibibyte.
pub const GIB: u64 = 1024 * MIB;
/// Smallest snapshot.
pub const MIN_COW: u64 = 2 * GIB;
/// Largest snapshot.
pub const MAX_COW: u64 = 16 * GIB;
/// Share of the origin the base size takes, in percent.
pub const ORIGIN_PERCENT: u64 = 20;
/// Room on top of the swap files for all other writes.
pub const SWAP_MARGIN: u64 = 2 * GIB;
/// Free space left in the volume group after the snapshot.
pub const VG_RESERVE: u64 = 512 * MIB;
/// Total size of the three state volumes setup makes (256, 512 and 128
/// MiB).
pub const STATE_LVS: u64 = 896 * MIB;

/// Why no snapshot is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpaceRefusal {
    /// The swap files on the root LV need a snapshot above [`MAX_COW`].
    SwapOnRoot,
    /// The volume group has less free space than the snapshot and the
    /// reserve.
    VgFree,
    /// The extent size is 0, or one extent is above [`MAX_COW`]; no
    /// real volume group has such a size.
    ExtentSize,
}

impl SpaceRefusal {
    /// The helper's code.
    pub fn code(self) -> &'static str {
        match self {
            SpaceRefusal::SwapOnRoot | SpaceRefusal::VgFree => INSUFFICIENT_SPACE,
            SpaceRefusal::ExtentSize => crate::codes::LVM_REPORT_INVALID,
        }
    }

    /// The detail code, when there is one.
    pub fn detail(self) -> Option<&'static str> {
        match self {
            SpaceRefusal::SwapOnRoot => Some(LVM_SWAP_ON_ROOT),
            SpaceRefusal::VgFree => Some(LVM_VG_FREE),
            SpaceRefusal::ExtentSize => None,
        }
    }
}

/// The base size: 20% of the origin within [`MIN_COW`] and [`MAX_COW`].
pub fn base_size(origin_size: u64) -> u64 {
    let share = u128::from(origin_size) * u128::from(ORIGIN_PERCENT) / 100;
    u64::try_from(share)
        .unwrap_or(MAX_COW)
        .clamp(MIN_COW, MAX_COW)
}

/// The size of the snapshot in bytes, a whole number of extents.
///
/// `swap_on_root` is the sum of the sizes of the swap files in use on
/// the file system of the root LV, 0 when swap is elsewhere or off.
pub fn cow_size(
    origin_size: u64,
    swap_on_root: u64,
    extent_size: u64,
) -> Result<u64, SpaceRefusal> {
    if extent_size == 0 || extent_size > MAX_COW {
        return Err(SpaceRefusal::ExtentSize);
    }
    let for_swap = swap_on_root
        .checked_add(SWAP_MARGIN)
        .filter(|n| *n <= MAX_COW)
        .ok_or(SpaceRefusal::SwapOnRoot)?;
    let wanted = base_size(origin_size).max(for_swap);
    // wanted <= MAX_COW and extent_size <= MAX_COW: no overflow.
    let rounded = wanted.div_ceil(extent_size) * extent_size;
    if rounded <= MAX_COW {
        return Ok(rounded);
    }
    // An extent size that does not divide the cap: the largest whole
    // number of extents under the cap is the size, if the swap files
    // and the margin still fit in it.
    let capped = MAX_COW / extent_size * extent_size;
    if for_swap > capped {
        return Err(SpaceRefusal::SwapOnRoot);
    }
    Ok(capped)
}

/// The free space the volume group must have to take a snapshot of
/// this size: the snapshot and [`VG_RESERVE`].
pub fn free_needed(cow: u64) -> u64 {
    cow.saturating_add(VG_RESERVE)
}

/// The size of the snapshot to take, or why none is taken.
pub fn snapshot_size(
    origin_size: u64,
    swap_on_root: u64,
    extent_size: u64,
    vg_free: u64,
) -> Result<u64, SpaceRefusal> {
    let cow = cow_size(origin_size, swap_on_root, extent_size)?;
    if vg_free < free_needed(cow) {
        return Err(SpaceRefusal::VgFree);
    }
    Ok(cow)
}

/// The free space setup needs before it makes the state volumes: those
/// volumes, the snapshot and the reserve.
pub fn setup_free_needed(cow: u64) -> u64 {
    free_needed(cow).saturating_add(STATE_LVS)
}

#[cfg(test)]
#[path = "cow_tests.rs"]
mod tests;

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Rule 2 of the executor's placement rule on its own: whether a mount is
//! of a local file system that is still there after a reboot. The rest
//! of the rule stays in the executor's host crate, which re-exports this
//! under its old names.

use pezate_rollback_core::place::{FS_TYPE_NOT_ALLOWED, NOT_BLOCK_DEVICE};

pub use crate::mountinfo::Mount;

/// The file system types a place may be on (local block devices).
pub const ALLOWED_TYPES: &[&str] = &["btrfs", "ext4", "xfs"];

/// Rule 2's kind of a mount, on its own: one of [`ALLOWED_TYPES`]
/// (else [`FS_TYPE_NOT_ALLOWED`]) whose source is a block device, a path
/// under `/dev/` (else [`NOT_BLOCK_DEVICE`]). The one test of "is this a
/// local file system that is still there after a reboot", shared with the
/// root rollback helper's tombstone.
pub fn check_kind(m: &Mount) -> Result<(), &'static str> {
    if !ALLOWED_TYPES.contains(&m.fstype.as_str()) {
        return Err(FS_TYPE_NOT_ALLOWED);
    }
    if !m.source.starts_with("/dev/") {
        return Err(NOT_BLOCK_DEVICE);
    }
    Ok(())
}

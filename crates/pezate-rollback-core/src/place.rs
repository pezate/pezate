// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The placement words the root helper gives as they are: the details of
//! the placement rule it shares with the executor.

/// The mount is of a file system type other than btrfs, ext4 and XFS
/// (tmpfs, ramfs, NFS, CIFS/SMB, Ceph, 9p, overlay, FUSE, unknown).
pub const FS_TYPE_NOT_ALLOWED: &str = "fs_type_not_allowed";
/// An ext4, XFS or btrfs mount whose source is not a local block device
/// (`/dev/...`).
pub const NOT_BLOCK_DEVICE: &str = "not_block_device";
/// `/proc/self/mountinfo` cannot be read or parsed.
pub const PLACE_MOUNTINFO_UNREADABLE: &str = "mountinfo_unreadable";

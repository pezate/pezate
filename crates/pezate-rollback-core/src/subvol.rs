// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The subvolume mounted as `/` and the bounds of btrfs subvolume IDs.

/// The btrfs ID of the top-level subvolume (`BTRFS_FS_TREE_OBJECTID`).
pub const FS_TREE_ID: u64 = 5;
/// The first ID of a created subvolume (`BTRFS_FIRST_FREE_OBJECTID`).
pub const FIRST_SUBVOL_ID: u64 = 256;
/// The last ID of a created subvolume (`BTRFS_LAST_FREE_OBJECTID`).
pub const LAST_SUBVOL_ID: u64 = u64::MAX - 255;
/// Most bytes of a recorded subvolume path (`PATH_MAX`).
pub const MAX_SUBVOL_PATH: usize = 4096;

/// The subvolume mounted as `/`, from the `subvolid=` and `subvol=`
/// options of its line in `/proc/self/mountinfo` (the path with its octal
/// escapes decoded). Recorded at step 0 with the snapshot
/// (`default_subvol_id`, `default_subvol_path`), for the root rollback
/// helper, which checks the default subvolume against it before it
/// switches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSubvolume {
    id: u64,
    path: String,
}

impl RootSubvolume {
    /// `id` and `path` as the helper accepts them: the ID is 5 (the top
    /// level) or a created subvolume's (256 to 2^64-256); the path starts
    /// with `/`, has no NUL and is at most [`MAX_SUBVOL_PATH`] bytes; the
    /// path is `/` exactly when the ID is 5. `None` otherwise.
    pub fn new(id: u64, path: &str) -> Option<RootSubvolume> {
        let id_ok = id == FS_TREE_ID || (FIRST_SUBVOL_ID..=LAST_SUBVOL_ID).contains(&id);
        let path_ok =
            path.starts_with('/') && !path.contains('\0') && path.len() <= MAX_SUBVOL_PATH;
        if !id_ok || !path_ok || (id == FS_TREE_ID) != (path == "/") {
            return None;
        }
        Some(RootSubvolume {
            id,
            path: path.to_string(),
        })
    }

    /// The btrfs subvolume ID.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The path from the top level, with its leading `/`.
    pub fn path(&self) -> &str {
        &self.path
    }
}

#[cfg(test)]
#[path = "subvol_tests.rs"]
mod tests;

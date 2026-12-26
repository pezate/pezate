// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Reading the accounts files, bounded, and the uid and gid of this
//! process: the executor and the root rollback helper read them the same
//! way. The lookup in the bytes is [`pezate_rollback_core::accounts`].
//! A failure is the code word only (`users_unreadable`,
//! `bad_environment`); the executor wraps it in its start error.

use std::io::Read;
use std::path::Path;

use pezate_rollback_core::accounts::MAX_ACCOUNTS_FILE;

/// Read an accounts file, bounded.
pub fn read_accounts(path: &Path) -> Result<Vec<u8>, &'static str> {
    let f = std::fs::File::open(path).map_err(|_| "users_unreadable")?;
    let mut buf = Vec::new();
    f.take(MAX_ACCOUNTS_FILE + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "users_unreadable")?;
    if buf.len() as u64 > MAX_ACCOUNTS_FILE {
        return Err("users_unreadable");
    }
    Ok(buf)
}

/// The uid of this process, from the owner of `/proc/self`.
pub fn my_uid() -> Result<u32, &'static str> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .map_err(|_| "bad_environment")
}

/// The gid of this process, from the group of `/proc/self`.
pub fn my_gid() -> Result<u32, &'static str> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.gid())
        .map_err(|_| "bad_environment")
}

#[cfg(test)]
#[path = "accounts_tests.rs"]
mod tests;

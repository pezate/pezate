// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Whether the executor still uses an older configuration.
//!
//! The executor reads `/etc/pezate/pezate.toml` once, at start, and gives
//! the sha256 of the bytes it loaded in its `status` and `show` answers.
//! This command reads the file now (it is `root:root 0644`, readable by
//! every user) and hashes it the same way
//! ([`pezate_plan_model::config_hash`]). When the two differ, `pezate
//! status` and the first lines of `pezate show` and `pezate approve` give
//! [`EXECUTOR_CONFIG_STALE`] with its fixed sentence. Nothing is refused
//! here: the executor's own configuration still decides what is allowed.

use std::io::Read;
use std::path::Path;

pub use pezate_plan_model::config_hash::{
    CONFIG_PATH, EXECUTOR_CONFIG_STALE, EXECUTOR_CONFIG_STALE_TEXT,
};

/// Largest file read, in bytes: the configuration's own limit.
pub const MAX_CONFIG_BYTES: u64 = pezate_config::MAX_BYTES as u64;

/// The sha256 of the configuration at `path` now. A missing file hashes
/// as empty bytes, as the executor takes a missing file for the defaults.
/// `None` when it cannot be told (unreadable, not a regular file, larger
/// than [`MAX_CONFIG_BYTES`]): then no warning is given.
pub fn current_sha256(path: &Path) -> Option<String> {
    read_current(path).map(|b| pezate_plan_model::config_hash::sha256(&b))
}

/// The bytes of the configuration at `path` now, by the rules of
/// [`current_sha256`]: a missing file is empty bytes; `None` when it
/// cannot be told.
pub fn read_current(path: &Path) -> Option<Vec<u8>> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Vec::new()),
        Err(_) => return None,
    };
    if !f.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    f.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_CONFIG_BYTES {
        return None;
    }
    Some(buf)
}

/// The executor's hash from an answer, when it has the right form.
fn executor_hash(h: Option<&str>) -> Option<&str> {
    h.filter(|h| pezate_plan_model::is_sha256(h))
}

/// Whether the executor's configuration (`executor`, from its answer)
/// differs from the file now (`current`, [`current_sha256`]).
pub fn stale(executor: Option<&str>, current: Option<&str>) -> bool {
    pezate_plan_model::config_hash::stale(executor_hash(executor), current)
}

/// Add [`EXECUTOR_CONFIG_STALE`] to the warnings of a `status` answer
/// when [`stale`], once and last.
pub fn add_warning(s: &mut pezate_ipc::ExecStatus, current: Option<&str>) {
    if stale(s.config_sha256.as_deref(), current)
        && !s.warnings.iter().any(|w| w == EXECUTOR_CONFIG_STALE)
    {
        s.warnings.push(EXECUTOR_CONFIG_STALE.to_string());
    }
}

/// The first lines of `pezate show` and `pezate approve`: the warning line
/// when [`stale`], or nothing.
pub fn header(executor: Option<&str>, current: Option<&str>) -> String {
    if stale(executor, current) {
        super::warning_lines(&[EXECUTOR_CONFIG_STALE.to_string()])
    } else {
        String::new()
    }
}

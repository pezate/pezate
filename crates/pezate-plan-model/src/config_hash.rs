// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Which configuration the executor uses.
//!
//! The executor (`pezated-exec`) reads `/etc/pezate/pezate.toml` once, at
//! start; the planner reads it at every run. After an administrator
//! changes the file, the planner uses the new one and the executor still
//! the old one, and the executor's refusals (`path_not_allowed`, ...) do
//! not say why. So the executor reports the [`sha256`] of the bytes it
//! loaded (`config_sha256` in its `status` answer), the planner sends the
//! hash of the bytes it used with each `submit`, and `pezate status`,
//! `pezate show` and the planner compare: another hash is
//! [`EXECUTOR_CONFIG_STALE`], with the fixed [`EXECUTOR_CONFIG_STALE_TEXT`].
//! The hash never decides what is allowed.
//!
//! A missing file counts as empty bytes, as the executor takes a missing
//! file for the built-in defaults. This module does no I/O.

/// The configuration file.
pub const CONFIG_PATH: &str = "/etc/pezate/pezate.toml";

/// The warning when the file now differs from what the executor loaded.
pub const EXECUTOR_CONFIG_STALE: &str = "executor_config_stale";

/// The fixed English sentence for [`EXECUTOR_CONFIG_STALE`].
pub const EXECUTOR_CONFIG_STALE_TEXT: &str = "the executor still uses an older configuration; \
check that no procedure is running, then restart pezated-exec.";

/// `sha256:<hex>` of the configuration bytes as read (empty for a missing
/// file).
pub fn sha256(bytes: &[u8]) -> String {
    crate::hash_bytes(bytes)
}

/// Whether the executor's configuration (`executor`, from its answer) is
/// not the one on disk now (`current`). Unknown on either side is not
/// stale: nothing is claimed that was not measured.
pub fn stale(executor: Option<&str>, current: Option<&str>) -> bool {
    matches!((executor, current), (Some(e), Some(c)) if e != c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stale_only_when_both_are_known_and_differ() {
        let a = sha256(b"[allow]\n");
        let b = sha256(b"");
        assert!(a.starts_with("sha256:") && a.len() == 71);
        assert!(crate::is_sha256(&a));
        assert_ne!(a, b);
        assert!(stale(Some(&a), Some(&b)));
        assert!(!stale(Some(&a), Some(&a)));
        assert!(!stale(None, Some(&a)));
        assert!(!stale(Some(&a), None));
        assert!(!stale(None, None));
        assert!(EXECUTOR_CONFIG_STALE_TEXT.is_ascii());
        assert!(EXECUTOR_CONFIG_STALE_TEXT.contains("restart pezated-exec"));
        assert!(EXECUTOR_CONFIG_STALE_TEXT.contains("no procedure is running"));
    }
}

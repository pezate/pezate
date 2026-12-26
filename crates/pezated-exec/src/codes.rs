// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Why the daemon did not start, or stopped, and the exit status for each.

use std::fmt;

/// A startup or fatal error. `code` is stable; `detail` is a code from the
/// layer below (never file contents), for the journal only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartError {
    /// Stable code.
    pub code: &'static str,
    /// The code of the underlying error, if any.
    pub detail: Option<&'static str>,
    /// The configuration field the error is about (`table.key`), if known.
    pub field: Option<&'static str>,
    /// A fixed English sentence that says what to do, if there is one
    /// ([`pezate_config::Error::hint`]). Never holds file content.
    pub hint: Option<&'static str>,
}

impl StartError {
    /// An error with no detail.
    pub fn new(code: &'static str) -> StartError {
        StartError {
            code,
            detail: None,
            field: None,
            hint: None,
        }
    }

    /// An error with the code of the underlying error.
    pub fn with(code: &'static str, detail: &'static str) -> StartError {
        StartError {
            code,
            detail: Some(detail),
            field: None,
            hint: None,
        }
    }

    /// `config_invalid` for a configuration the reader refused: its code,
    /// the field it is about and the fix hint, when known.
    pub fn config(code: &'static str, field: Option<&'static str>) -> StartError {
        StartError {
            code: "config_invalid",
            detail: Some(code),
            field,
            hint: pezate_config::Error { code, field }.hint(),
        }
    }

    /// The process exit status for this error.
    pub fn exit_code(&self) -> u8 {
        exit_code(self.code)
    }
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `<code>` or `<code> (<detail>` always comes first: log readers
        // match on that start.
        match (self.detail, self.field) {
            (Some(d), Some(field)) => write!(f, "{} ({}, field {})", self.code, d, field)?,
            (Some(d), None) => write!(f, "{} ({})", self.code, d)?,
            (None, Some(field)) => write!(f, "{} (field {})", self.code, field)?,
            (None, None) => f.write_str(self.code)?,
        }
        match self.hint {
            Some(h) => write!(f, ": {h}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for StartError {}

/// Every code [`StartError`] can carry, with its exit status.
pub const CODES: &[(&str, u8)] = &[
    ("socket_activation_unsupported", 2),
    ("bad_arguments", 2),
    ("bad_environment", 2),
    ("users_unreadable", 3),
    ("user_missing", 3),
    ("config_invalid", 4),
    // pezate.toml must be readable by group and others (root:root 0644).
    ("config_not_world_readable", 4),
    ("signers_invalid", 5),
    ("already_running", 6),
    ("state_unreadable", 7),
    ("state_invalid", 7),
    ("state_missing", 7),
    // The root runner's host id file holds another id than the state.
    ("runner_host_id_mismatch", 7),
    // The placement rule refused the state or log directory at start
    // (nothing was written).
    ("state_inside_snapshot", 7),
    ("state_location_unknown", 7),
    ("log_truncated", 8),
    ("log_mismatch", 9),
    ("log_invalid", 10),
    ("log_rotation_failed", 10),
    // The last rotation number (pezate_auditlog::MAX_ROTATION) is in use.
    ("log_rotation_exhausted", 10),
    ("fs_open_failed", 11),
    ("host_failed", 11),
    ("restore_failed", 12),
    ("runtime_dir_invalid", 13),
    ("socket_bind_failed", 13),
    ("socket_dir_invalid", 13),
    ("socket_group_mismatch", 13),
    ("socket_mode_mismatch", 13),
    ("log_write_failed", 14),
    ("state_write_failed", 14),
    ("host_id_write_failed", 14),
    ("core_failed", 15),
];

/// The exit status for `code`; 1 for a code not in [`CODES`].
pub fn exit_code(code: &str) -> u8 {
    CODES
        .iter()
        .find(|(c, _)| *c == code)
        .map_or(1, |(_, n)| *n)
}

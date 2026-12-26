// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The notifier's status file for `pezate status`
//! ([`pezate_config::notify_status`]).
//!
//! At the end of every run the notifier writes
//! `/run/pezate-notify-status/notify-status.json`: whether it used the
//! safe defaults (the webhook off) because its settings could not be used
//! ([`crate::config::Invalid`], logged as `notify_config_invalid`), and
//! then only the code and the field, each from a fixed list or `other`.
//! The reason, a value of the configuration, a URL or a key is never
//! written.
//!
//! It is written with [`crate::write::write_atomic_mode`]: a new
//! temporary file in the same directory, mode 0644, synced, renamed over
//! the old one. A failure to write changes nothing in the run: one fixed
//! line goes to standard error ([`NOT_WRITTEN`]) and the run goes on.

use std::io::Write;
use std::path::Path;

use pezate_config::notify_status::{
    Fallback, NotifyStatus, NOTIFY_STATUS_FILE, NOTIFY_STATUS_MODE,
};

use crate::config::Invalid;

pub use pezate_config::notify_status::NOTIFY_STATUS_DIR;

/// The one line logged when the status file cannot be written.
pub const NOT_WRITTEN: &str = "pezate-notify: the status file for pezate status was not written";

/// The status of a run at `now` (seconds since 1970) whose settings had
/// `invalid` wrong.
pub fn of_run(now: i64, invalid: Option<&Invalid>) -> NotifyStatus {
    NotifyStatus {
        time: u64::try_from(now).unwrap_or(0),
        fallback: invalid.map(|i| Fallback::new(i.code, i.field)),
    }
}

/// Write the status of a run as `dir/notify-status.json`, atomically,
/// mode 0644. `Err` holds the code of [`crate::write::write_atomic_mode`].
pub fn write(dir: &Path, now: i64, invalid: Option<&Invalid>) -> Result<(), &'static str> {
    let bytes = of_run(now, invalid).encode();
    crate::write::write_atomic_mode(dir, NOTIFY_STATUS_FILE, &bytes, NOTIFY_STATUS_MODE)
}

/// [`write`], and on failure [`NOT_WRITTEN`] to `log`; nothing else
/// changes.
pub fn write_or_log(dir: &Path, now: i64, invalid: Option<&Invalid>, log: &mut dyn Write) {
    if write(dir, now, invalid).is_err() {
        let _ = writeln!(log, "{NOT_WRITTEN}");
    }
}

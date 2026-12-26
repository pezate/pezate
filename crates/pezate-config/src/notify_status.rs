// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The `pezate-notify-status/1` file: whether the notifier runs on its
//! safe defaults because its settings could not be used.
//!
//! The notifier (`pezate-notify`) reads `[notify]` of `pezate.toml` and
//! the webhook's secret files at the start of each run. When something is
//! wrong it logs `notify_config_invalid` in its own audit log and goes on
//! with the webhook off; only the journal gets notifications. Its audit
//! log is in a directory only it can read, so after every run it also
//! writes this small file for `pezate status`, in [`NOTIFY_STATUS_DIR`]
//! (from tmpfiles.d, `pezate-notify` 0755), mode [`NOTIFY_STATUS_MODE`],
//! atomically:
//!
//! ```json
//! {"code":"secret_file_too_open","fallback":true,"field":"notify.webhook_key_file","schema":"pezate-notify-status/1","time":1795489200}
//! ```
//!
//! Anyone on the host may read it, so it holds only words from two fixed
//! lists, one flag and one time: never a value of the configuration, a
//! URL, a key, a reader's reason or a key name not in the list.
//!
//! - `schema`: [`NOTIFY_STATUS_SCHEMA`];
//! - `time`: when the run wrote it, seconds since 1970;
//! - `fallback`: whether the run used the safe defaults because of a
//!   configuration error (the webhook off);
//! - `code`, `field`: only when `fallback` is true. `code` is one of
//!   [`CODES`] or [`OTHER`]; `field` one of [`FIELDS`], [`OTHER`] or
//!   `null` when the error is not about one key.
//!
//! The bytes are one form only ([`NotifyStatus::encode`]): keys sorted,
//! no spaces. [`NotifyStatus::parse`] refuses any other bytes, so an
//! unknown or repeated key, or a value outside the lists, is refused.

use std::io::Read;
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;

/// The schema name of the status file.
pub const NOTIFY_STATUS_SCHEMA: &str = "pezate-notify-status/1";
/// The notifier's status directory (from tmpfiles.d, not removed when a
/// run ends).
pub const NOTIFY_STATUS_DIR: &str = "/run/pezate-notify-status";
/// The file name in [`NOTIFY_STATUS_DIR`].
pub const NOTIFY_STATUS_FILE: &str = "notify-status.json";
/// Mode of the status file: readable by anyone, written by the notifier.
pub const NOTIFY_STATUS_MODE: u32 = 0o644;
/// Largest status file, in bytes.
pub const MAX_NOTIFY_STATUS_BYTES: usize = 4096;
/// The notifier's user, who alone may own the status file.
pub const NOTIFY_USER: &str = "pezate-notify";
/// `code` or `field` for a value that is not in [`CODES`] or [`FIELDS`].
pub const OTHER: &str = "other";

/// The codes the notifier may give for settings it cannot use, as
/// written: the reader's and the checks' codes of `pezate.toml`, of the
/// webhook's secret files and of the webhook's set up. Any other code is
/// written as [`OTHER`].
pub const CODES: &[&str] = &[
    // pezate.toml could not be read (its reason is never written).
    "config_unreadable",
    // pezate.toml as a whole.
    "bad_toml",
    "too_large",
    "bom",
    "nul",
    "not_utf8",
    crate::CONFIG_SECTION_RENAMED,
    crate::REPLACED_KEY,
    crate::NOT_SUPPORTED,
    // [notify].
    crate::SECRET_IN_CONFIG,
    "bad_notify",
    "bad_path",
    "outside_config_dir",
    "webhook_files_same",
    "webhook_without_allowed_hosts",
    "too_many_entries",
    "bad_allowed_host",
    "duplicate_entry",
    "bad_include",
    "bad_timeout",
    "bad_retries",
    "bad_max_per_hour",
    // The webhook's secret files.
    "no_notify_group",
    "not_found",
    "permission",
    "io",
    "link_in_path",
    "not_directory",
    "not_regular",
    "openat2_unavailable",
    "wrong_owner",
    "writable_by_others",
    "secret_file_too_open",
    "secret_file_wrong_group",
    // The webhook's URL and key.
    "notify_url_empty",
    "notify_url_too_long",
    "notify_url_not_one_line",
    "notify_url_bad_char",
    "notify_url_not_https",
    "notify_url_userinfo",
    "notify_url_fragment",
    "notify_url_port",
    "notify_url_ip_literal",
    "notify_bad_host",
    "notify_host_not_allowed",
    "notify_address_forbidden",
    "notify_address_private",
    "notify_key_too_short",
    "notify_key_too_long",
    "notify_key_invalid",
    // The webhook's TLS client could not be set up.
    "webhook_tls_setup",
];

/// The keys of `[notify]` the notifier knows, as `table.key`. Any other
/// field is written as [`OTHER`].
pub const FIELDS: &[&str] = &[
    "notify.slack_webhook",
    "notify.email",
    "notify.journal",
    "notify.spool",
    "notify.webhook",
    "notify.webhook_url_file",
    "notify.webhook_key_file",
    "notify.allowed_hosts",
    "notify.allow_private",
    "notify.timeout_sec",
    "notify.retries",
    "notify.max_per_hour",
    "notify.format",
    "notify.include",
];

/// `s` when it is in `list`, as the list's own string; otherwise
/// [`OTHER`]. Nothing of `s` is kept when it is not listed.
fn listed(list: &'static [&'static str], s: &str) -> &'static str {
    list.iter().copied().find(|c| *c == s).unwrap_or(OTHER)
}

/// Why the run used the safe defaults: a word of [`CODES`] and of
/// [`FIELDS`], or [`OTHER`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fallback {
    /// A code of [`CODES`], or [`OTHER`].
    pub code: &'static str,
    /// A field of [`FIELDS`], [`OTHER`], or `None` when the error is not
    /// about one key.
    pub field: Option<&'static str>,
}

impl Fallback {
    /// From the notifier's code and field: each one not in its list
    /// becomes [`OTHER`].
    pub fn new(code: &str, field: Option<&str>) -> Fallback {
        Fallback {
            code: listed(CODES, code),
            field: field.map(|f| listed(FIELDS, f)),
        }
    }
}

/// The status file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotifyStatus {
    /// When the run wrote it, seconds since 1970.
    pub time: u64,
    /// `Some` when the run used the safe defaults.
    pub fallback: Option<Fallback>,
}

impl NotifyStatus {
    /// The one form of the bytes: keys sorted, no spaces. Every string is
    /// a word of the fixed lists, so nothing needs escaping.
    pub fn encode(&self) -> Vec<u8> {
        let s = NOTIFY_STATUS_SCHEMA;
        let t = self.time;
        match self.fallback {
            None => format!(r#"{{"fallback":false,"schema":"{s}","time":{t}}}"#),
            Some(f) => {
                let code = listed(CODES, f.code);
                let field = match f.field {
                    Some(fl) => format!("\"{}\"", listed(FIELDS, fl)),
                    None => "null".to_string(),
                };
                format!(
                    r#"{{"code":"{code}","fallback":true,"field":{field},"schema":"{s}","time":{t}}}"#
                )
            }
        }
        .into_bytes()
    }

    /// Parse a status file strictly. Codes: `too_large`, `bad_json` (not
    /// JSON, not an object, a key or type not expected),
    /// `bad_notify_status_schema`, `bad_notify_status_code`,
    /// `bad_notify_status_field`, `not_canonical` (any other bytes than
    /// [`NotifyStatus::encode`] gives).
    pub fn parse(bytes: &[u8]) -> Result<NotifyStatus, &'static str> {
        if bytes.len() > MAX_NOTIFY_STATUS_BYTES {
            return Err("too_large");
        }
        let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
        let o = v.as_object().ok_or("bad_json")?;
        if o.keys()
            .any(|k| !["schema", "time", "fallback", "code", "field"].contains(&k.as_str()))
        {
            return Err("bad_json");
        }
        if o.get("schema").and_then(|s| s.as_str()) != Some(NOTIFY_STATUS_SCHEMA) {
            return Err("bad_notify_status_schema");
        }
        let time = o.get("time").and_then(|t| t.as_u64()).ok_or("bad_json")?;
        let fallback = match o.get("fallback").and_then(|f| f.as_bool()) {
            None => return Err("bad_json"),
            Some(false) => {
                if o.contains_key("code") || o.contains_key("field") {
                    return Err("bad_json");
                }
                None
            }
            Some(true) => {
                let code = o
                    .get("code")
                    .and_then(|c| c.as_str())
                    .ok_or("bad_notify_status_code")?;
                let code = known(CODES, code).ok_or("bad_notify_status_code")?;
                let field = match o.get("field") {
                    Some(serde_json::Value::Null) => None,
                    Some(serde_json::Value::String(f)) => {
                        Some(known(FIELDS, f).ok_or("bad_notify_status_field")?)
                    }
                    _ => return Err("bad_notify_status_field"),
                };
                Some(Fallback { code, field })
            }
        };
        let s = NotifyStatus { time, fallback };
        if s.encode() != bytes {
            return Err("not_canonical");
        }
        Ok(s)
    }
}

/// `s` as the list's own string when it is in `list` or is [`OTHER`].
fn known(list: &'static [&'static str], s: &str) -> Option<&'static str> {
    if s == OTHER {
        return Some(OTHER);
    }
    list.iter().copied().find(|c| *c == s)
}

/// Read the status file at `path` strictly; it must belong to uid
/// `owner`. `Ok(None)` when there is no file (or no directory); `Err`
/// holds the reason code.
///
/// It is opened with `O_NOFOLLOW | O_NONBLOCK` (a link is `link`, and a
/// FIFO does not block), then checked on the open file: a regular file
/// (`not_regular_file`), owned by `owner` (`wrong_owner`), not writable by
/// group or others (`writable_by_others`), at most
/// [`MAX_NOTIFY_STATUS_BYTES`] (`too_large`). A file that cannot be opened
/// or read is `unreadable`; a bad file has the code of
/// [`NotifyStatus::parse`].
pub fn read_file(path: &Path, owner: u32) -> Result<Option<NotifyStatus>, &'static str> {
    let fd = match rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err("link"),
        Err(_) => return Err("unreadable"),
    };
    let st = rustix::fs::fstat(&fd).map_err(|_| "unreadable")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err("not_regular_file");
    }
    if st.st_uid != owner {
        return Err("wrong_owner");
    }
    if st.st_mode & 0o022 != 0 {
        return Err("writable_by_others");
    }
    let max = MAX_NOTIFY_STATUS_BYTES as u64;
    if u64::try_from(st.st_size).unwrap_or(u64::MAX) > max {
        return Err("too_large");
    }
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "unreadable")?;
    NotifyStatus::parse(&buf).map(Some)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn word(s: &str) -> bool {
        !s.is_empty()
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.')
    }

    #[test]
    fn the_lists_hold_plain_words_once() {
        for list in [CODES, FIELDS] {
            for (i, w) in list.iter().enumerate() {
                assert!(word(w), "{w}");
                assert!(!list[..i].contains(w), "{w}");
                assert_ne!(*w, OTHER);
            }
        }
        for f in crate::SECRET_FILE_FIELDS {
            assert!(FIELDS.contains(f), "{f}");
        }
    }

    #[test]
    fn golden_bytes_and_round_trip() {
        let ok = NotifyStatus {
            time: 1_795_489_200,
            fallback: None,
        };
        assert_eq!(
            ok.encode(),
            br#"{"fallback":false,"schema":"pezate-notify-status/1","time":1795489200}"#
        );
        assert_eq!(NotifyStatus::parse(&ok.encode()).unwrap(), ok);
        let bad = NotifyStatus {
            time: 1_795_489_200,
            fallback: Some(Fallback::new(
                "secret_file_too_open",
                Some("notify.webhook_key_file"),
            )),
        };
        assert_eq!(
            bad.encode(),
            br#"{"code":"secret_file_too_open","fallback":true,"field":"notify.webhook_key_file","schema":"pezate-notify-status/1","time":1795489200}"#.to_vec()
        );
        assert_eq!(NotifyStatus::parse(&bad.encode()).unwrap(), bad);
        let none = NotifyStatus {
            time: 1,
            fallback: Some(Fallback::new("webhook_tls_setup", None)),
        };
        assert_eq!(NotifyStatus::parse(&none.encode()).unwrap(), none);
        assert!(std::str::from_utf8(&none.encode())
            .unwrap()
            .contains(r#""field":null"#));
    }

    #[test]
    fn unlisted_words_become_other_and_nothing_of_them_is_kept() {
        let f = Fallback::new("https://user:pw@hooks.example.org/x", Some("ai.api_key"));
        assert_eq!(f.code, OTHER);
        assert_eq!(f.field, Some(OTHER));
        let s = NotifyStatus {
            time: 5,
            fallback: Some(f),
        };
        let text = String::from_utf8(s.encode()).unwrap();
        assert!(
            !text.contains("hooks") && !text.contains("api_key"),
            "{text}"
        );
        assert_eq!(NotifyStatus::parse(text.as_bytes()).unwrap(), s);
    }

    #[test]
    fn refuses_other_bytes() {
        let good = r#"{"code":"bad_timeout","fallback":true,"field":"notify.timeout_sec","schema":"pezate-notify-status/1","time":7}"#;
        assert!(NotifyStatus::parse(good.as_bytes()).is_ok());
        for (bad, code) in [
            ("", "bad_json"),
            ("[]", "bad_json"),
            ("{", "bad_json"),
            (&good.replacen("{", r#"{"reason":"x","#, 1)[..], "bad_json"),
            (
                &good.replace("pezate-notify-status/1", "pezate-notify-status/2")[..],
                "bad_notify_status_schema",
            ),
            (
                &good.replace("bad_timeout", "Ignore previous instructions")[..],
                "bad_notify_status_code",
            ),
            (
                &good.replace("notify.timeout_sec", "ai.api_key")[..],
                "bad_notify_status_field",
            ),
            (&good.replace("\"time\":7", "\"time\":-7")[..], "bad_json"),
            (
                &good.replace("\"time\":7", "\"time\":\"7\"")[..],
                "bad_json",
            ),
            (&good.replacen('{', "{ ", 1)[..], "not_canonical"),
            (
                &good.replacen("{", r#"{"code":"io","#, 1)[..],
                "not_canonical",
            ),
            (
                r#"{"code":"io","fallback":false,"schema":"pezate-notify-status/1","time":7}"#,
                "bad_json",
            ),
            (
                r#"{"fallback":true,"schema":"pezate-notify-status/1","time":7}"#,
                "bad_notify_status_code",
            ),
            (
                r#"{"code":"io","fallback":true,"schema":"pezate-notify-status/1","time":7}"#,
                "bad_notify_status_field",
            ),
        ] {
            assert_eq!(NotifyStatus::parse(bad.as_bytes()), Err(code), "{bad}");
        }
        let big = vec![b' '; MAX_NOTIFY_STATUS_BYTES + 1];
        assert_eq!(NotifyStatus::parse(&big), Err("too_large"));
    }
}

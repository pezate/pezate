// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The notifier's part of `pezate status`: whether it runs on its safe
//! defaults because its settings could not be used.
//!
//! When `[notify]` of `/etc/pezate/pezate.toml` or the webhook's secret
//! files cannot be used, the notifier logs `notify_config_invalid` in its
//! own audit log (a directory only it can read) and goes on with the
//! webhook off. After every run it writes
//! `/run/pezate-notify-status/notify-status.json`
//! ([`pezate_config::notify_status`]); this command reads it strictly with
//! [`notify_status::read_file`]: opened without following links, then on
//! the open file a regular file, owned by the user `pezate-notify` (its
//! uid from `/etc/passwd`, as the planner's part looks up `pezate`), not
//! writable by group or others, at most 4 KiB, and the one byte form of
//! the schema.
//!
//! | File | Warning |
//! |---|---|
//! | missing (or its directory: `/run` is emptied at boot, and an older package has no directory), or no user `pezate-notify` | none |
//! | `fallback` is false | none |
//! | `fallback` is true | [`CONFIG_FALLBACK`] with the code and, if any, the field, each a word of the fixed lists or `other` |
//! | cannot be opened or read, a link, not a regular file, another owner, writable by group or others, too large, not the schema's form | [`CONFIG_FALLBACK`] with `unknown` |
//!
//! A refused file is not silent, as `planner_unit_unchecked` is not when
//! the planner's unit cannot be checked: someone may have put it there in
//! the notifier's place, so whether the notifier is on its defaults is
//! not known. A file this user cannot open is refused too: the directory
//! and the file are readable by everyone, so a file that cannot be read
//! is a sign that something is wrong, and silence would read as "the
//! notifier is on its configuration". Only a file or directory that is
//! not there (just installed, or downgraded), or no user pezate-notify,
//! is silent.
//!
//! The warning's sentence is fixed ([`pezate_render::heading::STATUS_WARNINGS`]).
//! It is printed after the planner's other warnings; `status --json` has
//! it in `notifier_warnings`, objects with `code` and `detail` (string or
//! null), as `planner_warnings`. Warnings never change the exit code.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pezate_config::notify_status::{self, NotifyStatus, CODES, FIELDS, OTHER};
use pezate_render::heading as h;
use pezate_render::ident;
use serde_json::{json, Value};

/// `notify_config_fallback`.
pub const CONFIG_FALLBACK: &str = "notify_config_fallback";
/// The detail of [`CONFIG_FALLBACK`] when the file was refused.
pub const UNKNOWN: &str = "unknown";

/// Every code of this part.
pub const ALL: &[&str] = &[CONFIG_FALLBACK];

/// The notifier's user, who alone may own its status file.
pub const NOTIFY_USER: &str = notify_status::NOTIFY_USER;

/// Where the notifier writes its status file.
pub fn notify_status_path() -> PathBuf {
    Path::new(notify_status::NOTIFY_STATUS_DIR).join(notify_status::NOTIFY_STATUS_FILE)
}

/// One warning: a code of [`ALL`] and a checked value, if any.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// The code.
    pub code: &'static str,
    /// The value in brackets.
    pub detail: Option<String>,
}

/// The warnings of this host, read now.
pub fn load() -> Vec<Warning> {
    let owner =
        pezate_plan_model::collect_status::passwd_uid(Path::new("/etc/passwd"), NOTIFY_USER);
    read_at(&notify_status_path(), owner)
}

/// The warnings from the status file at `path`, which must belong to
/// `owner` (`None`: no user `pezate-notify`, nothing is said).
pub fn read_at(path: &Path, owner: Option<u32>) -> Vec<Warning> {
    match owner {
        Some(uid) => warnings(notify_status::read_file(path, uid)),
        None => Vec::new(),
    }
}

/// A word fit to print: the list's own string, or [`OTHER`] for anything
/// not in `list` (checked again here, whatever the reader gave).
fn listed(list: &'static [&'static str], s: &str) -> &'static str {
    list.iter().copied().find(|c| *c == s).unwrap_or(OTHER)
}

/// The warnings of one read of the status file.
pub fn warnings(read: Result<Option<NotifyStatus>, &'static str>) -> Vec<Warning> {
    match read {
        // Not there (or its directory).
        Ok(None) => Vec::new(),
        Ok(Some(NotifyStatus { fallback: None, .. })) => Vec::new(),
        Ok(Some(NotifyStatus {
            fallback: Some(f), ..
        })) => {
            let code = listed(CODES, f.code);
            let detail = match f.field {
                Some(fl) => format!("{code}, {}", listed(FIELDS, fl)),
                None => code.to_string(),
            };
            vec![Warning {
                code: CONFIG_FALLBACK,
                detail: Some(detail),
            }]
        }
        Err(_) => vec![Warning {
            code: CONFIG_FALLBACK,
            detail: Some(UNKNOWN.to_string()),
        }],
    }
}

/// The warnings for a person, one line each.
pub fn human(ws: &[Warning]) -> String {
    let mut o = String::new();
    for w in ws {
        let text = h::STATUS_WARNINGS
            .iter()
            .find(|(c, _)| *c == w.code)
            .map_or("", |(_, t)| *t);
        let _ = write!(o, "{}: {}: {text}", h::WARNING, w.code);
        if let Some(d) = &w.detail {
            let _ = write!(o, " ({})", ident(d));
        }
        o.push('\n');
    }
    o
}

/// The value of `notifier_warnings` in `status --json`.
pub fn json_warnings(ws: &[Warning]) -> Value {
    Value::Array(
        ws.iter()
            .map(|w| json!({"code": w.code, "detail": w.detail}))
            .collect(),
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use pezate_config::notify_status::Fallback;
    use std::fs;
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    use std::sync::atomic::{AtomicUsize, Ordering};

    static N: AtomicUsize = AtomicUsize::new(0);

    /// A temporary directory, removed when dropped.
    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl Dir {
        fn new(tag: &str) -> Dir {
            let d = std::env::temp_dir().join(format!(
                "pezate-cli-notifier-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Dir(d)
        }

        fn file(&self) -> PathBuf {
            self.0.join("notify-status.json")
        }

        fn uid(&self) -> u32 {
            fs::metadata(&self.0).unwrap().uid()
        }

        fn put(&self, bytes: &[u8], mode: u32) {
            fs::write(self.file(), bytes).unwrap();
            fs::set_permissions(self.file(), fs::Permissions::from_mode(mode)).unwrap();
        }

        fn warnings(&self) -> Vec<Warning> {
            read_at(&self.file(), Some(self.uid()))
        }
    }

    fn status(code: &str, field: Option<&str>) -> Vec<u8> {
        NotifyStatus {
            time: 1_795_489_200,
            fallback: Some(Fallback::new(code, field)),
        }
        .encode()
    }

    fn unknown() -> Vec<Warning> {
        vec![Warning {
            code: CONFIG_FALLBACK,
            detail: Some(UNKNOWN.into()),
        }]
    }

    fn sentence() -> &'static str {
        h::STATUS_WARNINGS
            .iter()
            .find(|(c, _)| *c == CONFIG_FALLBACK)
            .expect("a sentence")
            .1
    }

    #[test]
    fn a_missing_file_or_directory_is_silent() {
        let d = Dir::new("missing");
        assert_eq!(d.warnings(), []);
        assert_eq!(
            read_at(&d.0.join("no-such-dir/notify-status.json"), Some(d.uid())),
            []
        );
        // No user pezate-notify: nothing to say, whatever the file.
        d.put(b"not json", 0o644);
        assert_eq!(read_at(&d.file(), None), []);
    }

    #[test]
    fn an_unreadable_file_is_unknown() {
        let unknown = vec![Warning {
            code: CONFIG_FALLBACK,
            detail: Some(UNKNOWN.to_string()),
        }];
        let d = Dir::new("unreadable");
        d.put(&status("bad_timeout", Some("notify.timeout_sec")), 0o000);
        // Root reads it anyway; the check only holds for other users.
        if fs::File::open(d.file()).is_err() {
            assert_eq!(d.warnings(), unknown);
        }
        assert_eq!(warnings(Err("unreadable")), unknown);
    }

    #[test]
    fn no_fallback_is_silent() {
        let d = Dir::new("good");
        let ok = NotifyStatus {
            time: 1_795_489_200,
            fallback: None,
        };
        d.put(&ok.encode(), 0o644);
        assert_eq!(d.warnings(), []);
    }

    #[test]
    fn a_fallback_is_a_warning_with_its_listed_words() {
        let d = Dir::new("fallback");
        d.put(
            &status("secret_file_too_open", Some("notify.webhook_key_file")),
            0o644,
        );
        let ws = d.warnings();
        assert_eq!(
            ws,
            [Warning {
                code: CONFIG_FALLBACK,
                detail: Some("secret_file_too_open, notify.webhook_key_file".into()),
            }]
        );
        assert_eq!(
            human(&ws),
            format!(
                "Warning: notify_config_fallback: {} (secret_file_too_open, notify.webhook_key_file)\n",
                sentence()
            )
        );
        d.put(&status("webhook_tls_setup", None), 0o644);
        assert_eq!(d.warnings()[0].detail.as_deref(), Some("webhook_tls_setup"));
        d.put(&status("bad_ai_endpoint", Some("ai.endpoint")), 0o644);
        assert_eq!(d.warnings()[0].detail.as_deref(), Some("other, other"));
    }

    #[test]
    fn a_refused_file_is_a_warning_with_unknown() {
        let good = status("bad_timeout", Some("notify.timeout_sec"));
        // A link, even to a good file.
        let d = Dir::new("link");
        let real = d.0.join("real.json");
        fs::write(&real, &good).unwrap();
        symlink(&real, d.file()).unwrap();
        assert_eq!(d.warnings(), unknown());
        // Not a regular file.
        let d = Dir::new("dir");
        fs::create_dir(d.file()).unwrap();
        assert_eq!(d.warnings(), unknown());
        // Another owner (the uid is injected: no root needed).
        let d = Dir::new("owner");
        d.put(&good, 0o644);
        assert_eq!(read_at(&d.file(), Some(d.uid().wrapping_add(1))), unknown());
        assert_eq!(d.warnings().len(), 1);
        assert_ne!(d.warnings(), unknown());
        // Writable by group, or by others.
        for mode in [0o664, 0o646] {
            d.put(&good, mode);
            assert_eq!(d.warnings(), unknown(), "{mode:o}");
        }
        // Too large: over 4 KiB, even when it would parse.
        let mut big = good.clone();
        big.extend(vec![b' '; notify_status::MAX_NOTIFY_STATUS_BYTES]);
        d.put(&big, 0o644);
        assert_eq!(d.warnings(), unknown());
        // Not the schema's form.
        let text = String::from_utf8(good.clone()).unwrap();
        for bad in [
            "not json".to_string(),
            String::new(),
            text.replace("pezate-notify-status/1", "pezate-notify-status/9"),
            text.replace("bad_timeout", "see https://evil.example.org"),
            text.replacen('{', r#"{"reason":"x","#, 1),
            text.replacen('{', "{ ", 1),
        ] {
            d.put(bad.as_bytes(), 0o644);
            assert_eq!(d.warnings(), unknown(), "{bad}");
        }
    }

    #[test]
    fn json_has_the_code_and_detail() {
        let d = Dir::new("json");
        d.put(&status("bad_timeout", Some("notify.timeout_sec")), 0o644);
        assert_eq!(
            json_warnings(&d.warnings()),
            json!([{"code": "notify_config_fallback",
                    "detail": "bad_timeout, notify.timeout_sec"}])
        );
        assert_eq!(
            json_warnings(&unknown()),
            json!([{"code": "notify_config_fallback", "detail": "unknown"}])
        );
        assert_eq!(json_warnings(&[]), json!([]));
    }

    #[test]
    fn the_sentence_is_fixed_ascii_and_points_to_the_log() {
        for code in ALL {
            assert!(h::STATUS_WARNINGS.iter().any(|(c, _)| c == code), "{code}");
            assert!(!pezate_ipc::warning::ALL.contains(code), "{code}");
        }
        let t = sentence();
        assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
        for what in [
            "webhook off",
            "configuration",
            "journalctl -u pezate-notify",
            "notify_config_invalid",
        ] {
            assert!(t.contains(what), "{what}");
        }
    }
}

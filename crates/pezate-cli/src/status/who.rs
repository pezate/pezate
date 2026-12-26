// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Who paused the executor, and who rejected an approved plan: the lines
//! at the top of `pezate status` ([`h::PAUSED_SINCE`],
//! [`h::APPROVED_PLAN_REJECTED`]).
//!
//! The executor keeps uids only (from the peer credentials of the
//! request). The name printed is the user name of that uid in
//! `/etc/passwd` (passwd(5): `name:password:UID:GID:GECOS:directory:shell`),
//! read here, bounded, only when it is a plain name; otherwise the uid
//! itself is printed. A time that is not a UTC time is printed as
//! [`h::TIME_UNREADABLE`]. Nothing the executor sent is printed unchecked.

use std::io::Read;
use std::path::Path;

use pezate_render::heading as h;
use pezate_render::ident;

/// The user database read for names.
pub const PASSWD: &str = "/etc/passwd";
/// Most bytes of [`PASSWD`] read; a longer file is read up to here.
pub const MAX_PASSWD: u64 = 1 << 20;
/// Longest user name printed.
pub const MAX_NAME: usize = 32;
/// The `<time>` and `<user>` of [`h::PAUSED_SINCE`] when the executor is
/// paused but does not say since when: a pause it read from a state saved
/// before a pause kept its origin, or an executor too old to say. Who or
/// what began such a pause cannot be known, so it is never shown as
/// [`h::PAUSED_BY_EXECUTOR`].
pub const PAUSE_ORIGIN_UNKNOWN: &str = "(unknown)";

/// One plan rejected after its approval, as the executor reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectedApproved<'a> {
    /// The plan id.
    pub plan_id: &'a str,
    /// Who rejected it, when the executor kept it.
    pub by_uid: Option<u32>,
    /// When, from the executor's clock.
    pub at: Option<&'a str>,
}

/// Whether `s` is a plain user name: a letter or `_` first, then
/// letters, digits, `_`, `.` or `-`, at most [`MAX_NAME`] bytes, with an
/// optional final `$` (a machine account).
pub fn is_plain_name(s: &str) -> bool {
    let body = s.strip_suffix('$').unwrap_or(s);
    !body.is_empty()
        && s.len() <= MAX_NAME
        && body
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// The name of `uid` in the passwd text `text`: the first entry with that
/// UID, when its name is plain ([`is_plain_name`]).
pub fn name_in(text: &str, uid: u32) -> Option<String> {
    let want = uid.to_string();
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .find(|l| l.split(':').nth(2) == Some(want.as_str()))
        .and_then(|l| l.split(':').next())
        .filter(|n| is_plain_name(n))
        .map(str::to_string)
}

/// The name of `uid` in the passwd file at `path`, read up to
/// [`MAX_PASSWD`] bytes; `None` when it cannot be read or has none.
pub fn name_of(path: &Path, uid: u32) -> Option<String> {
    let f = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    f.take(MAX_PASSWD).read_to_end(&mut bytes).ok()?;
    name_in(&String::from_utf8_lossy(&bytes), uid)
}

/// `uid`'s name by `names`, or the uid when it has none.
fn user(uid: u32, names: &dyn Fn(u32) -> Option<String>) -> String {
    names(uid).unwrap_or_else(|| uid.to_string())
}

fn time(t: Option<&str>) -> String {
    match t.filter(|t| pezate_ipc::utc::parse(t).is_some()) {
        Some(t) => t.to_string(),
        None => h::TIME_UNREADABLE.to_string(),
    }
}

/// The lines at the top of `status`: [`h::PAUSED_SINCE`] while paused
/// ([`PAUSE_ORIGIN_UNKNOWN`] for the time and, unless a uid is given, the
/// user when the executor does not say since when), then one
/// [`h::APPROVED_PLAN_REJECTED`]
/// per plan in `rejected`. `names` gives a uid's user name
/// ([`name_of`] with [`PASSWD`] in the command).
pub fn head_lines(
    paused: bool,
    paused_at: Option<&str>,
    paused_by_uid: Option<u32>,
    rejected: &[RejectedApproved<'_>],
    names: &dyn Fn(u32) -> Option<String>,
) -> String {
    let mut o = String::new();
    if paused {
        let who = match (paused_by_uid, paused_at) {
            (Some(u), _) => user(u, names),
            (None, Some(_)) => h::PAUSED_BY_EXECUTOR.to_string(),
            (None, None) => PAUSE_ORIGIN_UNKNOWN.to_string(),
        };
        let when = match paused_at {
            Some(_) => time(paused_at),
            None => PAUSE_ORIGIN_UNKNOWN.to_string(),
        };
        o.push_str(&h::paused_since_line(&when, &who));
        o.push('\n');
    }
    for r in rejected {
        let who = match r.by_uid {
            Some(u) => user(u, names),
            None => h::USER_UNKNOWN.to_string(),
        };
        o.push_str(&h::approved_rejected_line(
            &ident(r.plan_id),
            &who,
            &time(r.at),
        ));
        o.push('\n');
    }
    o
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const PASSWD_TEXT: &str = "root:x:0:0:root:/root:/bin/bash\n\
        # a comment:x:5:5\n\
        alice:x:1000:1000:Alice,,,:/home/alice:/bin/bash\n\
        bad\u{1b}name:x:1001:1001::/:/bin/sh\n\
        alice2:x:1000:1000::/:/bin/sh\n";

    fn names(uid: u32) -> Option<String> {
        name_in(PASSWD_TEXT, uid)
    }

    #[test]
    fn a_uid_is_named_from_passwd_or_printed_as_is() {
        assert_eq!(names(0).as_deref(), Some("root"));
        assert_eq!(names(1000).as_deref(), Some("alice"), "the first entry");
        assert_eq!(names(1001), None, "not a plain name");
        assert_eq!(names(5), None, "a comment is not an entry");
        assert_eq!(names(4242), None);
        for n in ["a", "_x", "a.b-c_1", "host$"] {
            assert!(is_plain_name(n), "{n}");
        }
        for n in ["", "1a", "-a", "a b", "a:b", "$", &"a".repeat(33)] {
            assert!(!is_plain_name(n), "{n}");
        }
    }

    #[test]
    fn the_head_lines() {
        let t = "2026-11-21T04:00:00Z";
        assert_eq!(
            head_lines(true, Some(t), Some(1000), &[], &names),
            "Paused since 2026-11-21T04:00:00Z by alice\n"
        );
        assert_eq!(
            head_lines(true, Some(t), Some(4242), &[], &names),
            "Paused since 2026-11-21T04:00:00Z by 4242\n"
        );
        assert_eq!(
            head_lines(true, Some(t), None, &[], &names),
            "Paused since 2026-11-21T04:00:00Z by the executor\n"
        );
        assert_eq!(
            head_lines(true, Some("yesterday\u{1b}[2J"), Some(0), &[], &names),
            "Paused since (unreadable) by root\n"
        );
        // Not paused: no line.
        assert_eq!(head_lines(false, Some(t), Some(0), &[], &names), "");
        assert_eq!(head_lines(false, None, None, &[], &names), "");
        // Paused with no time: a pause saved before its origin was kept,
        // or an older executor. Never "the executor".
        assert_eq!(
            head_lines(true, None, None, &[], &names),
            "Paused since (unknown) by (unknown)\n"
        );
        assert_eq!(
            head_lines(true, None, Some(0), &[], &names),
            "Paused since (unknown) by root\n"
        );
        let r = [
            RejectedApproved {
                plan_id: "pp-1",
                by_uid: Some(1000),
                at: Some(t),
            },
            RejectedApproved {
                plan_id: "pp-2",
                by_uid: None,
                at: None,
            },
        ];
        assert_eq!(
            head_lines(false, None, None, &r, &names),
            "Approved plan pp-1 was rejected by alice at 2026-11-21T04:00:00Z\n\
             Approved plan pp-2 was rejected by (unknown user) at (unreadable)\n"
        );
    }

    #[test]
    fn a_missing_passwd_names_nobody() {
        let dir = std::env::temp_dir().join(format!("pezate-who-{}", std::process::id()));
        assert_eq!(name_of(&dir.join("passwd"), 0), None);
    }
}

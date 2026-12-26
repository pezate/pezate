// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The auditor's path unit, [`UNIT`], so a person sees when it has failed
//! and plans are then audited only by `pezated-audit.timer`.
//!
//! Written from systemd.path(5) (a start limit hit by the triggered
//! service makes the path unit fail too, and it then no longer watches
//! its paths), systemctl(1) (`show`, `-p`, `reset-failed`, `start`) and
//! org.freedesktop.systemd1(5) (`LoadState`, `ActiveState`) only.
//!
//! One run of `systemctl show` with a fixed argument list ([`ARGS`]),
//! through the same runner as the fetcher's and the scanner's units
//! ([`super::units`], [`super::service`]): by absolute path, the
//! environment only `PATH` and `LANG=C`, no standard input, standard
//! error discarded, [`super::service::TIMEOUT`] and at most
//! [`MAX_OUTPUT`] bytes. Nothing is started, stopped or reset; the fix is
//! left to the person ([`FAILED_TEXT`]).
//!
//! The answer is parsed strictly ([`parse`]): one block with exactly
//! `Id` (which must be [`UNIT`]), `LoadState` and `ActiveState`, once
//! each, in any order. The values must be 1 to 64 bytes of `a-z`, `0-9`
//! and `-`, and are kept only as words of closed lists ([`LOAD_STATES`],
//! [`super::units::ACTIVE_STATES`], else `other`). Anything else is
//! unknown; systemd's own text is never printed. A unit that could not be
//! read does not make `status` fail.
//!
//! | `LoadState`, `ActiveState` | Printed | JSON `audit_path.failed` |
//! |---|---|---|
//! | `loaded`, `failed` | `Warning: audit_path_failed: ` [`FAILED_TEXT`] | `true` |
//! | any other | nothing | `false` |
//! | not read | nothing | `null` |

use pezate_render::ident;
use serde_json::{json, Value};
use std::path::Path;

use super::service::{run_systemctl, SYSTEMCTL};
use super::units::{closed, word, ACTIVE_STATES};

/// The auditor's path unit.
pub const UNIT: &str = "pezated-audit.path";
/// The whole argument list, fixed.
pub const ARGS: &[&str] = &[
    "show",
    "--no-pager",
    "-p",
    "Id",
    "-p",
    "LoadState",
    "-p",
    "ActiveState",
    UNIT,
];
/// The most bytes of the answer read; more is unknown.
pub const MAX_OUTPUT: usize = 1024;

/// The `LoadState` values kept (org.freedesktop.systemd1(5), and
/// `not-found` for a unit file that is not installed); any other is
/// [`super::units::OTHER`].
pub const LOAD_STATES: &[&str] = &["loaded", "not-found", "error", "masked"];

/// The code of the line printed when the unit has failed.
pub const FAILED_CODE: &str = "audit_path_failed";
/// The fixed sentence after the code, one line.
pub const FAILED_TEXT: &str = "pezated-audit.path has failed (for example after \
pezated-audit.service hit its start limit) and no longer starts the auditor when a \
plan is written; plans are audited only by pezated-audit.timer. After reading the \
journal (journalctl -u pezated-audit.service), run: sudo \
systemctl reset-failed pezated-audit.service pezated-audit.path, then, if \
pezated-audit.path is not active, sudo systemctl start pezated-audit.path (pezate \
does not reset it for you)";

/// What systemd says of the path unit, in closed words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathState {
    /// `LoadState`, a word of [`LOAD_STATES`] or `other`.
    pub load_state: &'static str,
    /// `ActiveState`, a word of [`ACTIVE_STATES`] or `other`.
    pub active_state: &'static str,
}

impl PathState {
    /// Installed and `failed`: it no longer watches its path.
    pub fn failed(&self) -> bool {
        self.load_state == "loaded" && self.active_state == "failed"
    }
}

/// Asks systemd about [`UNIT`], read only. `None` when `systemctl` is
/// missing, fails, takes too long or answers anything unexpected.
pub fn query() -> Option<PathState> {
    query_with(|p| p.is_file(), |p, a| run_systemctl(p, a, MAX_OUTPUT))
}

/// [`query`] with the file check and the run given, for tests, as
/// [`super::units::query_with`] takes them.
pub fn query_with(
    exists: impl Fn(&Path) -> bool,
    run: impl FnOnce(&Path, &[&str]) -> Result<Vec<u8>, &'static str>,
) -> Option<PathState> {
    let path = SYSTEMCTL.iter().map(Path::new).find(|p| exists(p))?;
    run(path, ARGS).ok().and_then(|out| parse(&out))
}

/// The path unit from `systemctl show`'s answer to [`ARGS`], or `None`
/// unless it is exactly the one block the module says.
pub fn parse(out: &[u8]) -> Option<PathState> {
    if out.len() > MAX_OUTPUT {
        return None;
    }
    let text = std::str::from_utf8(out).ok()?;
    let body = text.strip_suffix('\n')?;
    let (mut id, mut load, mut active) = (None, None, None);
    for line in body.split('\n') {
        let (key, value) = line.split_once('=')?;
        let fresh = match key {
            "Id" => {
                if value != UNIT {
                    return None;
                }
                id.replace(()).is_none()
            }
            "LoadState" => load.replace(closed(word(value)?, LOAD_STATES)).is_none(),
            "ActiveState" => active
                .replace(closed(word(value)?, ACTIVE_STATES))
                .is_none(),
            _ => return None,
        };
        if !fresh {
            return None;
        }
    }
    id?;
    Some(PathState {
        load_state: load?,
        active_state: active?,
    })
}

/// The line for a person: [`FAILED_CODE`] and [`FAILED_TEXT`] when the
/// unit has failed; nothing otherwise, also when it was not read.
pub fn human(p: Option<&PathState>) -> String {
    match p {
        Some(p) if p.failed() => format!("Warning: {FAILED_CODE}: {}\n", ident(FAILED_TEXT)),
        _ => String::new(),
    }
}

/// The value of `audit_path` in `status --json`.
pub fn json(p: Option<&PathState>) -> Value {
    match p {
        None => json!({
            "name": UNIT,
            "load_state": null,
            "active_state": null,
            "failed": null,
        }),
        Some(p) => json!({
            "name": UNIT,
            "load_state": p.load_state,
            "active_state": p.active_state,
            "failed": p.failed(),
        }),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const FAILED: &[u8] = b"Id=pezated-audit.path\nLoadState=loaded\nActiveState=failed\n";

    /// `query_with` through the runner fake; the runs asked for.
    fn ask(out: Result<Vec<u8>, &'static str>) -> (Option<PathState>, Vec<Vec<String>>) {
        let runs = RefCell::new(Vec::new());
        let p = query_with(
            |p| p == Path::new("/usr/bin/systemctl"),
            |p, a| {
                assert_eq!(p, Path::new("/usr/bin/systemctl"));
                runs.borrow_mut()
                    .push(a.iter().map(|s| s.to_string()).collect());
                out
            },
        );
        (p, runs.into_inner())
    }

    #[test]
    fn the_run_is_fixed_and_read_only() {
        let (_, runs) = ask(Ok(FAILED.to_vec()));
        assert_eq!(
            runs,
            [[
                "show",
                "--no-pager",
                "-p",
                "Id",
                "-p",
                "LoadState",
                "-p",
                "ActiveState",
                "pezated-audit.path"
            ]]
        );
        for w in ["start", "restart", "reset-failed", "stop", "kill", "enable"] {
            assert!(!ARGS.contains(&w), "{w}");
        }
        // No systemctl: nothing is run, unknown.
        assert_eq!(query_with(|_| false, |_, _| unreachable!()), None);
    }

    #[test]
    fn failed_prints_the_fixed_line_and_fix() {
        let (p, _) = ask(Ok(FAILED.to_vec()));
        let p = p.unwrap();
        assert!(p.failed());
        let t = human(Some(&p));
        assert_eq!(t, format!("Warning: audit_path_failed: {FAILED_TEXT}\n"));
        assert_eq!(t.lines().count(), 1);
        for part in [
            "plans are audited only by pezated-audit.timer",
            "sudo systemctl reset-failed pezated-audit.service pezated-audit.path",
            "sudo systemctl start pezated-audit.path",
            "(pezate does not reset it for you)",
        ] {
            assert!(t.contains(part), "{part}");
        }
        assert_eq!(
            json(Some(&p)),
            json!({"name": "pezated-audit.path", "load_state": "loaded",
                   "active_state": "failed", "failed": true})
        );
    }

    #[test]
    fn other_states_print_nothing() {
        for (load, active) in [
            ("loaded", "active"),
            ("loaded", "inactive"),
            ("loaded", "activating"),
            ("not-found", "failed"),
            ("masked", "failed"),
            ("not-found", "inactive"),
        ] {
            let out = format!("LoadState={load}\nId=pezated-audit.path\nActiveState={active}\n");
            let (p, _) = ask(Ok(out.into_bytes()));
            let p = p.unwrap();
            assert!(!p.failed(), "{load} {active}");
            assert_eq!(human(Some(&p)), "", "{load} {active}");
            assert_eq!(json(Some(&p))["failed"], false);
            assert_eq!(json(Some(&p))["load_state"], load);
        }
        // Words outside the lists are `other`, never systemd's text.
        let (p, _) = ask(Ok(
            b"Id=pezated-audit.path\nLoadState=bad-setting\nActiveState=maintenance\n".to_vec(),
        ));
        let v = json(p.as_ref());
        assert_eq!(v["load_state"], "other");
        assert_eq!(v["active_state"], "other");
        assert_eq!(v["failed"], false);
    }

    #[test]
    fn unreadable_is_unknown_and_never_fails() {
        for why in [
            super::super::service::unchecked::FAILED,
            super::super::service::unchecked::TIMEOUT,
            super::super::service::unchecked::TOO_LARGE,
            super::super::service::unchecked::NOT_STARTED,
        ] {
            let (p, _) = ask(Err(why));
            assert_eq!(p, None);
        }
        assert_eq!(human(None), "");
        assert_eq!(
            json(None),
            json!({"name": "pezated-audit.path", "load_state": null,
                   "active_state": null, "failed": null})
        );
        let ok = std::str::from_utf8(FAILED).unwrap();
        let bad = [
            String::new(),
            ok.trim_end_matches('\n').to_string(),
            format!("{ok}\n"),
            format!("{ok}\nId=pezated-audit.path\n"),
            ok.replace("pezated-audit.path", "pezated-audit.timer"),
            ok.replace("LoadState=loaded\n", ""),
            ok.replace("ActiveState=failed\n", ""),
            ok.replace("Id=pezated-audit.path\n", ""),
            ok.replacen("LoadState=loaded", "LoadState=loaded\nLoadState=loaded", 1),
            ok.replacen("ActiveState=failed", "ActiveState=Failed", 1),
            ok.replacen("ActiveState=failed", "ActiveState=\u{1b}[31m", 1),
            ok.replacen("ActiveState=failed", "ActiveState=", 1),
            ok.replacen("ActiveState=failed", "ActiveState=fail ed", 1),
            ok.replacen("Id=", "Id=pezated-audit.path\nSubState=failed\nX=", 1),
            ok.replace('\n', "\r\n"),
            format!("{}\n", "a".repeat(MAX_OUTPUT)),
        ];
        for b in &bad {
            let (p, _) = ask(Ok(b.clone().into_bytes()));
            assert_eq!(p, None, "{b:?}");
        }
    }

    #[test]
    fn the_words_are_fixed_ascii() {
        for t in LOAD_STATES.iter().chain(&[UNIT, FAILED_CODE, FAILED_TEXT]) {
            assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
            assert_eq!(ident(t), *t);
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Depth-B, "Prepared for you to run": the codes and answers of a
//! procedure the executor stores but never applies, and the stage values
//! of the procedures it accepts ([`Stage`]).
//!
//! The executor alone decides the stage of a submitted procedure. Every
//! check that refuses (the form, the allow lists, the protected units,
//! the operations not built yet) refuses as before. A procedure that
//! passes all of them but that pezate cannot roll back, or cannot check,
//! is stored as a hand-off: it has no approval, no snapshot and no run.
//! A person fetches the stored bytes (`hand_off` on `admin.sock`) and the
//! `pezate` command writes them out as files to read and run by hand,
//! outside pezate's checks.
//!
//! Every string here is made by the executor (codes, hashes, times),
//! except `plan_id` and the values of [`HandOffFetched`] that come from
//! the procedure: its bytes, the paths outside the restore scope and the
//! new packages, each checked with [`is_header_value`] before the
//! procedure was stored.

use serde::{Deserialize, Serialize};

use crate::ScriptBundle;

/// What the executor does with an accepted procedure: the stage value
/// of the depth decision (spec section 2).
///
/// Always compared as a whole value (`==`, `match`), never by a prefix
/// of its name: `apply_irreversible` is not a kind of `apply`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Depth-A: waits for approval; pezate applies it with a restore
    /// point.
    Apply,
    /// Depth-A (irreversible apply): waits for approval like
    /// [`Stage::Apply`], but restore points are turned off
    /// (`snapshot.backend = "none"`), so pezate cannot roll it back. Its
    /// reasons always hold [`RESTORE_DISABLED_BY_ADMIN`]. Never approved
    /// automatically. No second approval step is added for it.
    ApplyIrreversible,
    /// Depth-B: stored for a person to read and run; pezate never
    /// applies it.
    HandOff,
}

impl Stage {
    /// The stage's code, as on the wire.
    pub fn code(self) -> &'static str {
        match self {
            Stage::Apply => "apply",
            Stage::ApplyIrreversible => "apply_irreversible",
            Stage::HandOff => "hand_off",
        }
    }

    /// The stage of `code`, compared as a whole string; `None` for any
    /// other string (a prefix, another case, an old word).
    pub fn from_code(code: &str) -> Option<Stage> {
        [Stage::Apply, Stage::ApplyIrreversible, Stage::HandOff]
            .into_iter()
            .find(|s| s.code() == code)
    }

    /// How heavy the stage is, in the order of spec section 2 (refuse >
    /// Depth-C > Depth-B > Depth-A (irreversible apply) > Depth-A with
    /// notice > Depth-A): the heavier one wins when several apply. The
    /// gaps are the stages this version does not make (Depth-A with
    /// notice, Depth-C).
    pub fn weight(self) -> u8 {
        match self {
            Stage::Apply => 0,
            Stage::ApplyIrreversible => 2,
            Stage::HandOff => 3,
        }
    }
}

/// The reason of [`Stage::ApplyIrreversible`]: the administrator chose
/// `snapshot.backend = "none"`, so no restore point is taken.
pub const RESTORE_DISABLED_BY_ADMIN: &str = "restore_disabled_by_admin";

/// Every reason a procedure can be [`Stage::ApplyIrreversible`], a closed
/// list.
pub const IRREVERSIBLE_REASONS: &[&str] = &[RESTORE_DISABLED_BY_ADMIN];

/// A stored hand-off's state. Separate from [`crate::State`]: a hand-off
/// never becomes a procedure to approve.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandOffState {
    /// Stored; can be fetched until it expires.
    Stored,
    /// Past the procedure's `expires_at`; no longer handed out.
    Expired,
    /// A person said it is not wanted (`reject`).
    Rejected,
}

impl HandOffState {
    /// The state's name, as in the answers.
    pub fn code(self) -> &'static str {
        match self {
            HandOffState::Stored => "stored",
            HandOffState::Expired => "expired",
            HandOffState::Rejected => "rejected",
        }
    }
}

/// It writes to places a rollback on this host does not restore: a file
/// outside the snapshot, or a boot part.
pub const OUTSIDE_RESTORE_SCOPE: &str = "outside_restore_scope";
/// pezate cannot make a restore point that takes effect on this host:
/// the boot configuration pins the subvolume or is not the shape
/// accepted, the `btrfs` program is missing, or snapper does not let
/// the executor take a snapshot.
pub const RESTORE_POINT_UNAVAILABLE: &str = "restore_point_unavailable";
/// It installs packages that are not installed yet, whose files pezate
/// cannot read before they are installed. The executor's cause is
/// `new_package_on_boot_eligible_host`, or
/// `new_package_on_diff_backup_host` for a package an update pulls in on
/// a host with the diff backup.
pub const NEW_PACKAGE_UNVERIFIED: &str = "new_package_unverified";
/// It has Level-B (script) steps, which pezate does not run.
pub const LEVEL_B_NOT_RUN: &str = "level_b_not_run";
/// The host's protection level keeps pezate from applying it.
pub const PROTECTION_LEVEL: &str = "protection_level";
/// It writes a file that a rollback on this host would restore, but that
/// the executor cannot write itself (its sandbox keeps most of the file
/// system read-only, such as `/etc`) and this version has no root helper
/// for. The executor's cause is `file_step_needs_helper`.
pub const EXECUTOR_CANNOT_WRITE: &str = "executor_cannot_write";
/// It has effects outside this machine. Not measured yet.
pub const OFF_HOST_EFFECT: &str = "off_host_effect";
/// It runs or loads files others than root can change. Not measured yet.
pub const WRITABLE_BY_OTHERS: &str = "writable_by_others";

/// Every reason a procedure can be a hand-off, a closed list, in the
/// order the reasons are given.
pub const REASONS: &[&str] = &[
    OUTSIDE_RESTORE_SCOPE,
    EXECUTOR_CANNOT_WRITE,
    RESTORE_POINT_UNAVAILABLE,
    NEW_PACKAGE_UNVERIFIED,
    LEVEL_B_NOT_RUN,
    PROTECTION_LEVEL,
    OFF_HOST_EFFECT,
    WRITABLE_BY_OTHERS,
];

/// The refusal of `approve`, `approve_dangerous`, `show`, `show_second`,
/// `show_rollback` and `rollback` for a hand-off: pezate does not apply
/// it. Given before any other check, signatures included.
pub const HAND_OFF_NOT_APPROVABLE: &str = "hand_off_not_approvable";
/// The fixed detail of [`HAND_OFF_NOT_APPROVABLE`].
pub const HAND_OFF_NOT_APPROVABLE_DETAIL: &str =
    "pezate does not apply this procedure; write it out with pezate hand-off";
/// A hand-off reached the path that applies procedures (a fault): it
/// becomes `invalid` and nothing changes.
pub const HAND_OFF_NOT_APPLICABLE: &str = "hand_off_not_applicable";
/// `hand_off` on a plan id that is not a stored hand-off.
pub const NOT_HAND_OFF: &str = "not_hand_off";
/// The executor holds as many stored hand-offs as it keeps
/// ([`MAX_HAND_OFF`]); the new one is refused.
pub const TOO_MANY_HAND_OFF: &str = "too_many_hand_off";
/// A value the hand-off's files would hold (a path, a package name or
/// version) has characters outside [`is_header_value`]: the procedure is
/// refused, not stored.
pub const HAND_OFF_HEADER_VALUE_REFUSED: &str = "hand_off_header_value_refused";

/// The new content of a file step holds a character [`is_hand_off_content`]
/// refuses: the procedure is refused, not stored, and the `pezate`
/// command writes nothing.
pub const HAND_OFF_CONTENT_REFUSED: &str = "hand_off_content_refused";

/// Whether `c` may not be in the new content of a file step that a
/// person writes by hand:
///
/// - NUL, the C0 controls but tab and newline (carriage return
///   included), DEL and the C1 controls: shown on a terminal they can
///   move the cursor or send escapes, and a carriage return rewrites a
///   line where the eye does not see it;
/// - the characters that change the direction of text or show nothing
///   (Unicode bidirectional controls, zero-width characters, the soft
///   hyphen, the Hangul fillers, the interlinear annotation marks, the
///   tags, the Mongolian free variation selectors and vowel separator,
///   the deprecated format characters U+206A to U+206F, the shorthand
///   format controls and the musical symbol format characters), and the
///   line and paragraph separators: the difference shown would not be
///   what is written;
/// - the variation selectors.
///
/// Tab, newline and every other character of valid UTF-8 may be there.
/// A `String` holds valid UTF-8 only, so no surrogate can be there either.
/// What the content means (an `include` line, say) is not looked at: the
/// person reads the difference and decides.
pub fn refused_content_char(c: char) -> bool {
    matches!(
        u32::from(c),
        0x00..=0x08
            | 0x0b..=0x1f
            | 0x7f..=0x9f
            | 0xad
            | 0x34f
            | 0x61c
            | 0x115f
            | 0x1160
            | 0x17b4
            | 0x17b5
            | 0x180b..=0x180f
            | 0x200b..=0x200f
            | 0x2028..=0x202e
            | 0x2060..=0x2064
            | 0x2066..=0x2069
            | 0x206a..=0x206f
            | 0x3164
            | 0xfe00..=0xfe0f
            | 0xfeff
            | 0xffa0
            | 0xfff9..=0xfffb
            | 0x1bca0..=0x1bca3
            | 0x1d173..=0x1d17a
            | 0xe0000..=0xe007f
            | 0xe0100..=0xe01ef
    )
}

/// Whether `content`, the new content of a file step, may be handed to a
/// person to write: none of its characters is [`refused_content_char`].
/// The executor checks every file step before it stores a hand-off, and
/// the `pezate` command again before it writes one out.
pub fn is_hand_off_content(content: &str) -> bool {
    !content.chars().any(refused_content_char)
}

/// Most hand-offs the executor keeps, in any state. Expired and rejected
/// ones are removed before a new one is stored (their events stay in the
/// audit log), so this many can be stored and not yet expired.
pub const MAX_HAND_OFF: usize = 16;

/// A new hand-off would make the executor's saved state larger than it
/// keeps room for hand-offs; the procedure is refused, not stored, and
/// the saved state stays as it was.
pub const HAND_OFF_STATE_TOO_LARGE: &str = "hand_off_state_too_large";

/// Most bytes of one value in a hand-off's files.
pub const MAX_HEADER_VALUE: usize = 4096;

/// A value that may go into a hand-off's files, in a comment line or in
/// single quotes in a command: 1 to [`MAX_HEADER_VALUE`] bytes of
/// `[A-Za-z0-9._/:+~@-]`, not starting with `-`. No quote, space, newline,
/// control, `$`, backslash or non-ASCII character can pass, so no value
/// can leave its line or its quotes. The executor checks every value
/// before it stores a hand-off, and the `pezate` command again before it
/// writes one out.
pub fn is_header_value(s: &str) -> bool {
    (1..=MAX_HEADER_VALUE).contains(&s.len())
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._/:+~@-".contains(&b))
}

/// A package a hand-off installs that is not installed yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewPackage {
    /// Its name, from the procedure.
    pub name: String,
    /// The version to install, from the procedure.
    pub version: String,
}

/// The fixed detail of one of the executor's causes: why gate 1 found the
/// boot configuration not of the shape accepted, for example
/// `rollback_boot_config_unknown` with `swapfile_in_root`. Both are codes
/// of the executor's closed lists, never a path or other outside text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CauseDetail {
    /// The cause, one of the hand-off's `causes`.
    pub cause: String,
    /// Its fixed detail.
    pub detail: String,
}

/// The successful answer of `submit` on `plan.sock`.
///
/// Empty (no stage) for an ordinary procedure that waits for approval:
/// the answer every older executor gave. For a hand-off, the stage and
/// the reasons ([`REASONS`]) and the executor's causes; for
/// [`Stage::ApplyIrreversible`], the stage and its reasons
/// ([`IRREVERSIBLE_REASONS`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submitted {
    /// [`Stage::HandOff`] for a hand-off, [`Stage::ApplyIrreversible`]
    /// for a procedure that waits for approval on a host without restore
    /// points; absent for an ordinary procedure that waits for approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<Stage>,
    /// Why: codes of [`REASONS`] for a hand-off, of
    /// [`IRREVERSIBLE_REASONS`] for [`Stage::ApplyIrreversible`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<String>,
    /// For a hand-off, the executor's own codes that led to the reasons
    /// (such as `new_package_on_diff_backup_host`), as `status` gives
    /// them; absent otherwise.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub causes: Vec<String>,
}

/// One stored hand-off, as `status` answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandOffStatus {
    /// The plan id.
    pub plan_id: String,
    /// Hash of the stored procedure.
    pub plan_hash: String,
    /// Its state.
    pub state: HandOffState,
    /// Why it is a hand-off, codes of [`REASONS`].
    pub reasons: Vec<String>,
    /// The executor's own codes that led to the reasons (such as
    /// `boot_outside_snapshot` or `outside_snapshot`).
    pub causes: Vec<String>,
    /// The fixed details of some causes (gate 1's boot findings). Absent
    /// when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<CauseDetail>,
    /// When the executor stored it, from its clock.
    pub stored_at: String,
    /// The procedure's `expires_at`.
    pub expires_at: String,
    /// How many times it was fetched with `hand_off`.
    #[serde(default)]
    pub fetched: u32,
}

/// The answer of `hand_off` on `admin.sock`: the stored bytes and what
/// the executor measured.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HandOffFetched {
    /// The plan id.
    pub plan_id: String,
    /// The hash the executor measured on the bytes it received.
    pub plan_hash: String,
    /// The procedure, the exact bytes received, as a string.
    pub plan: String,
    /// The texts of its script steps, as stored. Empty without script
    /// steps.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<ScriptBundle>,
    /// The host's package format (`deb` or `rpm`), from the executor's
    /// configuration.
    pub format: String,
    /// Why it is a hand-off, codes of [`REASONS`].
    pub reasons: Vec<String>,
    /// The executor's own codes that led to the reasons.
    pub causes: Vec<String>,
    /// The fixed details of some causes (gate 1's boot findings). Absent
    /// when there is none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<CauseDetail>,
    /// Where it writes that a rollback does not restore: file paths of
    /// the procedure, and the boot part classes of gate 1.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outside_scope: Vec<String>,
    /// The packages it installs that are not installed yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_packages: Vec<NewPackage>,
    /// The sha256 (`sha256:<hex>`) of the configuration the executor had
    /// loaded when it stored the hand-off, whose allow lists its checks
    /// used. Absent for a hand-off stored before it was kept: the
    /// `pezate` command then writes out no file step of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_sha256: Option<String>,
    /// When the executor stored it.
    pub stored_at: String,
    /// The procedure's `expires_at`.
    pub expires_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_values_cannot_leave_their_line_or_quotes() {
        for ok in [
            "/etc/app.conf",
            "openssl",
            "3.0.13-0ubuntu3.4",
            "1:2.3~rc1+dfsg-1",
            "nginx@main.service",
            "2026-11-26T05:00:00Z",
            "pp-1",
            "sha256:00ab",
        ] {
            assert!(is_header_value(ok), "{ok}");
        }
        for bad in [
            "",
            "-rf",
            "a b",
            "a'b",
            "a\"b",
            "a\nb",
            "a\rb",
            "a\tb",
            "$(id)",
            "`id`",
            "a\\b",
            "a;b",
            "a\u{1b}b",
            "a\u{202e}b",
            "\u{e9}",
        ] {
            assert!(!is_header_value(bad), "{bad:?}");
        }
        assert!(!is_header_value(&"a".repeat(MAX_HEADER_VALUE + 1)));
    }

    #[test]
    fn reasons_are_codes_and_listed_once() {
        let mut seen = std::collections::BTreeSet::new();
        for r in REASONS {
            assert!(r.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            assert!(seen.insert(*r));
        }
    }

    #[test]
    fn content_refuses_controls_and_invisible_characters_only() {
        for ok in [
            "",
            "a = 1\n",
            "no final newline",
            "\tkey\tvalue\n",
            "# \u{65e5}\u{672c}\u{8a9e}\n",
            "caf\u{e9} \u{2014} \u{1f600}",
            "~!@#$%^&*()_+`'\"\\|<>?\n",
        ] {
            assert!(is_hand_off_content(ok), "{ok:?}");
        }
        for c in [
            0x00, 0x01, 0x08, 0x0b, 0x0c, 0x0d, 0x1b, 0x1f, 0x7f, 0x80, 0x85, 0x9f, 0xad, 0x34f,
            0x61c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b, 0x180d, 0x180e, 0x180f, 0x200b, 0x200c,
            0x200d, 0x200e, 0x200f, 0x2028, 0x2029, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2060,
            0x2061, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069, 0x3164, 0xfe00, 0xfe0f, 0xfeff, 0xffa0,
            0xfff9, 0xfffa, 0xfffb, 0xe0000, 0xe0001, 0xe007f, 0xe0100, 0xe01ef, 0x206a, 0x206f,
            0x1bca0, 0x1bca3, 0x1d173, 0x1d17a,
        ] {
            let ch = char::from_u32(c).unwrap_or('\0');
            let s = format!("a = 1{ch}\n");
            assert!(!is_hand_off_content(&s), "U+{c:04X}");
        }
        // CRLF is refused: a carriage return.
        assert!(!is_hand_off_content("a = 1\r\n"));
        // The neighbours of the ranges pass.
        for c in [
            0x09, 0x0a, 0x20, 0x7e, 0xa0, 0xae, 0x180a, 0x1810, 0x2027, 0x202f, 0x2065, 0x2070,
            0xfe10, 0x1bc9f, 0x1bca4, 0x1d172, 0x1d17b, 0xe0080, 0xe01f0,
        ] {
            let ch = char::from_u32(c).unwrap_or('\0');
            assert!(!refused_content_char(ch), "U+{c:04X}");
        }
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn an_older_empty_answer_reads_as_no_stage() {
        let s: Submitted = serde_json::from_str("{}").unwrap();
        assert_eq!(s, Submitted::default());
        let s: Submitted =
            serde_json::from_str(r#"{"stage":"hand_off","reasons":["outside_restore_scope"]}"#)
                .unwrap();
        assert_eq!(s.stage, Some(Stage::HandOff));
        assert!(serde_json::from_str::<Submitted>(r#"{"run":true}"#).is_err());
    }
}

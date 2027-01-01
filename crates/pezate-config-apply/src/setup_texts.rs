// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The root screen of `--from-setup` and its last lines in the language
//! of the bundle.
//!
//! English stays the master: the code writes the English lines as
//! before. After the bundle is read, its language (one of the closed
//! list, checked by [`crate::from_setup::parse_bundle`]) chooses a table,
//! and the terminal ([`Translated`]) and standard output ([`Lines`])
//! replace each whole line that is one of [`KEYED`], exactly or in the
//! form of one of its `{name}` templates, by its translation, keeping the
//! values as the English line has them. Any other line (the lines of the
//! diff, the marked lines, codes) is shown as it is. What is read from
//! the terminal, and the answers accepted (Enter alone or `y` for yes;
//! `n`, `N` or `no` for no), do not change with the language.
//! Lines before the bundle is read, and every other mode of
//! `pezate-config-apply`, stay English.

use std::io::Write;

use pezate_i18n::Lang;

use crate::from_setup::{self as fs, Terminal};
use crate::{approver, setup_restart, setup_snapper};

/// The key and English text of each line translated. A template that
/// another one could also match comes first.
pub const KEYED: &[(&str, &str)] = &[
    ("apply.screen_header", fs::SCREEN_HEADER),
    ("apply.step_review", fs::STEP_REVIEW),
    ("apply.unchanged", fs::UNCHANGED_LINE),
    ("apply.unchanged_prompt", fs::UNCHANGED_PROMPT),
    ("apply.key_line", fs::KEY_LINE),
    ("apply.key_replace", fs::KEY_REPLACE_LINE),
    ("apply.mark_prompt", fs::MARK_PROMPT),
    ("apply.level_prompt", fs::LEVEL_PROMPT),
    ("apply.whole_prompt", fs::WHOLE_PROMPT),
    ("apply.count_line", fs::COUNT_LINE),
    ("apply.final_list", fs::review::LIST_HEADING),
    ("apply.final_prompt", fs::review::FINAL_PROMPT),
    ("apply.final_more", fs::review::MORE_LINE),
    ("apply.draw_fallback", fs::DRAW_FALLBACK_LINE),
    ("apply.declined", fs::DECLINED_LINE),
    ("apply.nothing_saved", fs::NOTHING_SAVED_LINE),
    ("apply.hand", fs::HAND_LINE),
    ("apply.key_kept", fs::KEY_KEPT_LINE),
    ("apply.final_group_1", fs::FINAL_SCREEN_GROUP[0]),
    ("apply.final_group_2", fs::FINAL_SCREEN_GROUP[1]),
    ("apply.final", fs::FINAL_SCREEN[0]),
    ("apply.diff_notice", fs::DIFF_NOTICE),
    ("apply.diff_notice_snapshot", DIFF_NOTICE_SNAPSHOT),
    ("apply.offer_header", fs::DIFF_BACKUP_OFFER_HEADER),
    ("apply.offer_risk", fs::DIFF_BACKUP_OFFER_RISK),
    ("apply.offer_prompt", fs::DIFF_BACKUP_OFFER_PROMPT),
    ("apply.offer_kept", fs::DIFF_BACKUP_OFFER_KEPT_LINE),
    ("apply.level_pl0", LEVEL_NOTES[0]),
    ("apply.level_pl1", LEVEL_NOTES[1]),
    ("apply.level_pl2", LEVEL_NOTES[2]),
    ("apply.level_pl3", LEVEL_NOTES[3]),
    ("apply.level_line", "Protection level: {level} ({from})."),
    (
        "apply.level_kept_from",
        "declared in /etc/pezate/pezate.toml; the setup keeps it",
    ),
    (
        "apply.level_chosen_from",
        "chosen by you in this setup; pezate cannot tell how important this server is",
    ),
    ("apply.level_not_declared", LEVEL_NOT_DECLARED),
    ("apply.level_invalid", LEVEL_INVALID),
    ("apply.level_not_declared_note", fs::LEVEL_NOT_DECLARED_NOTE),
    ("apply.approver_note", approver::APPROVER_NOTE),
    (
        "apply.approver_fingerprint_note",
        approver::APPROVER_FINGERPRINT_NOTE,
    ),
    (
        "apply.approver_passphrase_note",
        approver::APPROVER_PASSPHRASE_NOTE,
    ),
    ("apply.group_note", approver::GROUP_NOTE),
    ("apply.by_hand", approver::BY_HAND_LINE),
    ("apply.approver_already", APPROVER_ALREADY),
    (
        "apply.group_already",
        "Group: {name} is already in pezate-admin; not changed.",
    ),
    ("apply.registered", REGISTERED),
    ("apply.restart_note", setup_restart::RESTART_NOTE),
    ("apply.restart_failed", setup_restart::RESTART_FAILED_LINE),
    (
        "apply.fetch_not_started",
        setup_restart::FETCH_NOT_STARTED_LINE,
    ),
    ("apply.restarted", setup_restart::RESTARTED_LINE),
    ("apply.snapper_create_note", setup_snapper::CREATE_NOTE),
    ("apply.snapper_allow_note", SNAPPER_ALLOW_NOTE),
    ("apply.snapper_new_users", setup_snapper::NEW_CONFIG_USERS),
    ("apply.snapper_no_users", "(none)"),
    ("apply.snapper_exists", SNAPPER_EXISTS),
    ("apply.snapper_already", SNAPPER_ALREADY),
    ("apply.snapper_other_form", SNAPPER_OTHER_FORM),
    ("apply.snapper_created", setup_snapper::CREATED_LINE),
    (
        "apply.snapper_added",
        "added pezate-exec to ALLOW_USERS of {config}",
    ),
    (
        "apply.snapper_not_set_up",
        "Snapper: not set up by this setup, because {reason}",
    ),
    (
        "apply.snapper_why_level",
        "pezate does not apply changes on {level}.",
    ),
    (
        "apply.snapper_why_no_level",
        "no protection level is declared.",
    ),
    (
        "apply.snapper_why_backend",
        "snapshot.backend is not snapper.",
    ),
    ("apply.snapper_why_not_btrfs", "/ is not btrfs."),
    (
        "apply.snapper_why_not_installed",
        "snapper is not installed.",
    ),
    ("apply.snapper_why_exec_user", SNAPPER_WHY_EXEC_USER),
    ("apply.snapper_why_no_dir", SNAPPER_WHY_NO_DIR),
    ("apply.snapper_why_named", SNAPPER_WHY_NAMED),
    ("apply.snapper_why_unreadable", SNAPPER_WHY_UNREADABLE),
    ("apply.snapper_why_not_root", SNAPPER_WHY_NOT_ROOT),
    (
        "apply.snapper_kept",
        "kept: the snapper configuration {config} (created by this setup)",
    ),
    ("apply.timeline_by_hand", setup_snapper::TIMELINE_BY_HAND),
    ("apply.restore_by_hand_1", fs::RESTORE_BY_HAND[0]),
    ("apply.restore_by_hand_3", fs::RESTORE_BY_HAND[2]),
    ("apply.config_kept_by_hand_1", fs::CONFIG_KEPT_BY_HAND[0]),
    ("apply.remove_by_hand_1", fs::REMOVE_BY_HAND[0]),
    ("apply.by_hand_again", fs::REMOVE_BY_HAND[1]),
    ("apply.key_not_restored", KEY_NOT_RESTORED),
    ("apply.audit_failed", fs::AUDIT_FAILED_NOT_SENT_LINE),
    (
        "apply.group_added",
        "added {name} to the group pezate-admin",
    ),
    ("apply.reload_hint", crate::RELOAD_HINT),
    ("apply.executor_restart", crate::EXECUTOR_RESTART_LINE),
    (
        "apply.executor_restart_ask",
        crate::executor_restart::QUESTION,
    ),
    (
        "apply.executor_unreachable",
        crate::executor_restart::UNREACHABLE_LINE,
    ),
    (
        "apply.executor_restarted",
        crate::executor_restart::RESTARTED_LINE,
    ),
    (
        "apply.executor_restart_failed",
        "The executor did not restart (systemctl reported {state}). Check it with systemctl \
         status pezated-exec, then run sudo systemctl restart pezated-exec.",
    ),
    (
        "apply.wrote_key",
        "wrote {path} (mode 0600; the key is not shown)",
    ),
    ("apply.wrote", "wrote {path}"),
    (
        "apply.note_all_security",
        pezate_config_diff::NOTE_ALL_SECURITY,
    ),
    ("apply.diff_missing", DIFF_MISSING),
    ("apply.diff_no_changes", "No changes."),
    ("apply.diff_count", "{n} changes, {m} marked."),
    ("apply.nothing_written", fs::NOTHING_WRITTEN_LINE),
    ("apply.restored", fs::RESTORED_LINE),
    ("apply.restored_copy_kept", fs::RESTORED_COPY_KEPT_LINE),
    ("apply.restore_failed", fs::RESTORE_FAILED_LINE),
    ("apply.hint_too_many_marks", HINT_TOO_MANY_MARKS),
    ("apply.hint_changed", HINT_CHANGED),
    (
        "apply.hint_busy",
        "another setup is running; nothing was written",
    ),
    ("apply.hint_signer_exists", HINT_SIGNER_EXISTS),
    ("apply.hint_by_hand", HINT_BY_HAND),
    ("apply.hint_declined", "nothing was written"),
    ("apply.hint_level", fs::PROTECTION_LEVEL_NOT_OFFERED_HINT),
    ("apply.hint_refused", HINT_REFUSED),
];

/// The key and English text of each sentence of the review the
/// draw-only role shows (`fs::review::build`), translated by root
/// before it is sent and looked up by its key, not by its form on a
/// line: so a template may start with its value. Japanese only so far;
/// the other languages show English (checked by the tests with
/// `pezate_i18n::check_keyed_in`).
pub const REVIEW_KEYED: &[(&str, &str)] = &[
    ("review.files_heading", fs::review::FILES_HEADING),
    ("review.file_shown", fs::review::FILE_SHOWN),
    ("review.file_key", fs::review::FILE_KEY),
    ("review.file_copy", fs::review::FILE_COPY),
    ("review.facts_heading", fs::review::FACTS_HEADING),
    ("review.plain_on_purpose", fs::review::PLAIN_ON_PURPOSE),
    ("review.after_screen", fs::review::AFTER_SCREEN),
    ("review.check_code", fs::review::CHECK_CODE),
];

/// The languages [`REVIEW_KEYED`] is translated into.
pub const REVIEW_LANGS: &[Lang] = &[Lang::Ja];

/// `english`, one of [`REVIEW_KEYED`], in `lang`; English when it has
/// no translation there (or is not one of them).
pub fn review_text(lang: Lang, english: &'static str) -> &'static str {
    match REVIEW_KEYED.iter().find(|(_, e)| *e == english) {
        Some((key, _)) if REVIEW_LANGS.contains(&lang) => pezate_i18n::tr(lang, key, english),
        _ => english,
    }
}

/// [`fs::key_not_restored_line`] as a template.
pub const KEY_NOT_RESTORED: &str = "the AI key was not put back to the previous one: run the \
     setup again, or remove {path} by hand";
/// [`fs::diff_notice`] when a snapshot method is available: one line.
pub const DIFF_NOTICE_SNAPSHOT: &str = "Diff backup (experimental): pezate saves the \
     configuration files and the previous packages that this procedure changes. Other files \
     changed by package scripts, data and other state are not saved, so a rollback may not put \
     the system back completely. A snapshot method is available on this host, but the \
     administrator chose the diff backup in the configuration. The diff backup cannot restore \
     everything, and it does not undo changes made by hand.";
/// The lines of [`fs::level_note`], from `PL0` to `PL3`.
pub const LEVEL_NOTES: [&str; 4] = [
    "Protect-0: a test machine, where a problem affects nobody. pezate applies changes here.",
    "Protect-1: your own machine, where a problem affects only you. pezate applies changes here.",
    "Protect-2: other people depend on this server. pezate does not apply changes here in this \
     version: it collects advisories and reports only.",
    "Protect-3: critical or regulated. pezate does not apply changes here in this version: it \
     collects advisories and reports only.",
];
/// The first line of [`fs::level_lines`] when no level is declared.
pub const LEVEL_NOT_DECLARED: &str =
    "Protection level: not declared, so pezate treats this server as Protect-2.";
/// The first line of [`fs::level_lines`] for a level that is not valid.
pub const LEVEL_INVALID: &str = "Protection level: the line in /etc/pezate/pezate.toml is not \
     one of \"PL0\", \"PL1\", \"PL2\" or \"PL3\", so pezate treats this server as Protect-2.";
/// [`approver::approver_already_line`] as a template.
pub const APPROVER_ALREADY: &str = "Approval key: {fingerprint} is already registered as \
     /etc/pezate/signers.d/{file}; not written again.";
/// [`approver::registered_line`] as a template.
pub const REGISTERED: &str = "Approval key registered: {name} {fingerprint} in \
     /etc/pezate/signers.d/{file}. Your private key stays in ~/{private}, where pezate \
     approve, rollback and keep look for it.";
/// [`setup_snapper::allow_note`] as a template.
pub const SNAPPER_ALLOW_NOTE: &str = "Lets pezate's executor (the user pezate-exec) take and \
     remove snapshots of / with this configuration. Users already listed stay: {users}.";
/// [`setup_snapper::exists_line`] as a template.
pub const SNAPPER_EXISTS: &str =
    "Snapper: the configuration \"{config}\" for / exists; not created again.";
/// [`setup_snapper::already_line`] as a template.
pub const SNAPPER_ALREADY: &str =
    "Snapper: pezate-exec is already in ALLOW_USERS of \"{config}\"; not changed.";
/// [`setup_snapper::other_form_line`] as a template.
pub const SNAPPER_OTHER_FORM: &str = "Snapper: ALLOW_USERS of \"{config}\" has a form the \
     setup does not change; add pezate-exec by hand: sudo snapper -c {config} set-config \
     \"ALLOW_USERS=<the users listed now> pezate-exec\"";
/// The reasons of [`setup_snapper::plan`] that end with the way by hand.
pub const SNAPPER_WHY_EXEC_USER: &str = "the user pezate-exec is not a system user on this \
     server; set it up by hand: see pezate-config-apply(8).";
/// See [`SNAPPER_WHY_EXEC_USER`].
pub const SNAPPER_WHY_NO_DIR: &str =
    "the directory {dir} does not exist; set it up by hand: see pezate-config-apply(8).";
/// See [`SNAPPER_WHY_EXEC_USER`].
pub const SNAPPER_WHY_NAMED: &str = "the configuration named in snapshot.config does not \
     exist; set it up by hand: see pezate-config-apply(8).";
/// See [`SNAPPER_WHY_EXEC_USER`].
pub const SNAPPER_WHY_UNREADABLE: &str = "the configuration \"{config}\" could not be read \
     in full with these checks; set it up by hand: see pezate-config-apply(8).";
/// See [`SNAPPER_WHY_EXEC_USER`].
pub const SNAPPER_WHY_NOT_ROOT: &str =
    "the configuration \"{config}\" is not for /; set it up by hand: see pezate-config-apply(8).";
/// The first line of the diff's text form without a current file.
pub const DIFF_MISSING: &str =
    "There is no current configuration; changes are shown from the built-in defaults.";
/// The hints of [`fs::setup_hint`].
pub const HINT_TOO_MANY_MARKS: &str = "the change has more than 20 marked lines; nothing was \
     written. Run the setup again and choose fewer changes, or edit /etc/pezate/pezate.toml by \
     hand and run: sudo pezate-config-apply";
/// See [`HINT_TOO_MANY_MARKS`].
pub const HINT_CHANGED: &str =
    "/etc/pezate/pezate.toml changed while the setup ran; nothing was written. Run the setup again";
/// See [`HINT_TOO_MANY_MARKS`].
pub const HINT_SIGNER_EXISTS: &str = "/etc/pezate/signers.d already has a file of this name \
     with another key; it is never replaced and nothing was written. Move it away, or register \
     the key by hand, then run the setup again";
/// See [`HINT_TOO_MANY_MARKS`].
pub const HINT_BY_HAND: &str = "nothing was written. To add the approval key and the group by \
     hand, see \"2. Allow yourself to approve\" in the getting-started guide";
/// See [`HINT_TOO_MANY_MARKS`].
pub const HINT_REFUSED: &str = "the setup's proposal was refused; nothing was written. To \
     configure by hand, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply";

/// The ASCII texts each translation keeps as they are, as often as the
/// English text has them (checked by the tests with
/// `pezate_i18n::check_keyed`).
pub const VERBATIM: &[&str] = &[
    "[Y/n]",
    "[y/N]",
    "/etc/pezate/pezate.toml",
    "/etc/pezate/signers.d",
    "sudo pezate-config-apply",
    "--auto-policy",
    "sudo systemctl restart pezated-exec.service",
    "journalctl -u pezated-exec.service",
    "sudo usermod -a -G pezate-admin <your user>",
    "ssh-keygen -y",
    "\"PL0\"",
    "pezate-config-apply(8)",
    "pezate check",
    "pezate status",
    "sudo systemctl restart pezated-exec",
    "systemctl status pezated-exec",
    "snapshot.backend",
    "\"2. Allow yourself to approve\"",
    "sudo snapper -c",
    "systemctl reload polkit",
];

/// The language of the tables for the bundle's language.
pub fn lang_of(language: pezate_config::Language) -> Lang {
    Lang::from_tag(language.tag()).unwrap_or(Lang::En)
}

/// `text` (one line or more) as shown in `lang`. A step's heading line
/// (`== <name> ==`) keeps its marks and shows the name translated.
pub fn shown(lang: Lang, text: &str) -> String {
    if !text.contains("== ") {
        return pezate_i18n::tr_text(lang, KEYED, text);
    }
    text.split('\n')
        .map(
            |l| match l.strip_prefix("== ").and_then(|r| r.strip_suffix(" ==")) {
                Some(name) => format!("== {} ==", pezate_i18n::tr_line(lang, KEYED, name)),
                None => pezate_i18n::tr_line(lang, KEYED, l),
            },
        )
        .collect::<Vec<_>>()
        .join("\n")
}

/// The commands with spaces that a wrapped line of the screen never
/// breaks ([`pezate_i18n::wrap`]); words without spaces (paths, codes,
/// URLs) are never broken anyway.
pub const KEEP_WHOLE: &[&str] = &[
    "sudo pezate-config-apply",
    "sudo systemctl restart pezated-exec.service",
    "journalctl -u pezated-exec.service",
    "sudo usermod -a -G pezate-admin <your user>",
    "ssh-keygen -y",
    "pezate check",
    "pezate status",
    "sudo systemctl restart pezated-exec",
    "systemctl status pezated-exec",
    "sudo snapper -c",
    "systemctl reload polkit",
    "\"2. Allow yourself to approve\"",
];

/// `text` (one line or more) as the terminal shows it in `lang`, `width`
/// columns wide: [`shown`], with each line that is one of pezate's own
/// sentences ([`KEYED`], exactly or in the form of a template, at any
/// indentation) wrapped to `width` ([`pezate_i18n::wrap`]: no command,
/// path, code or URL is broken). The other lines (the diff's lines, the
/// marked lines, a step's heading, empty lines) are shown as they are.
pub fn shown_wrapped(lang: Lang, text: &str, width: usize) -> String {
    text.split('\n')
        .map(|l| {
            let line = shown(lang, l);
            if pezate_i18n::is_keyed(KEYED, l) {
                pezate_i18n::wrap(&line, width, KEEP_WHOLE).join("\n")
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The operator's terminal, with the lines written shown in a language
/// and wrapped to its width ([`shown_wrapped`]: 72 columns, or the
/// terminal's when it is narrower, but at least 40). Reading, flushing
/// and the signal characters are the terminal's own.
pub struct Translated {
    inner: Box<dyn Terminal>,
    lang: Lang,
}

impl Translated {
    /// `inner`, with the lines written shown in `lang`.
    pub fn new(inner: Box<dyn Terminal>, lang: Lang) -> Translated {
        Translated { inner, lang }
    }
}

impl Terminal for Translated {
    fn write_str(&mut self, s: &str) -> Result<(), ()> {
        let width = self.inner.wrap_width();
        self.inner.write_str(&shown_wrapped(self.lang, s, width))
    }

    fn columns(&mut self) -> Option<usize> {
        self.inner.columns()
    }

    fn wrap_width(&mut self) -> usize {
        self.inner.wrap_width()
    }

    fn rows(&mut self) -> Option<usize> {
        self.inner.rows()
    }

    fn rendered(&mut self, s: &str) -> String {
        let width = self.inner.wrap_width();
        shown_wrapped(self.lang, s, width)
    }

    fn read_line(&mut self) -> Result<Option<String>, ()> {
        self.inner.read_line()
    }

    fn flush_input(&mut self) -> Result<(), ()> {
        self.inner.flush_input()
    }

    fn flush_output(&mut self) -> Result<(), ()> {
        self.inner.flush_output()
    }

    fn wait(&mut self, d: std::time::Duration) {
        self.inner.wait(d)
    }

    fn is_terminal(&mut self) -> bool {
        self.inner.is_terminal()
    }

    fn set_signals(&mut self, on: bool) -> Result<(), ()> {
        self.inner.set_signals(on)
    }
}

/// Standard output, with each whole line shown in a language. A line is
/// held until its end; what is left without an end is written as it is
/// when this is dropped.
pub struct Lines<'a> {
    inner: &'a mut dyn Write,
    lang: Lang,
    held: Vec<u8>,
}

impl<'a> Lines<'a> {
    /// `inner`, with the lines written shown in `lang`.
    pub fn new(inner: &'a mut dyn Write, lang: Lang) -> Lines<'a> {
        Lines {
            inner,
            lang,
            held: Vec::new(),
        }
    }
}

impl Write for Lines<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.held.extend_from_slice(buf);
        while let Some(i) = self.held.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = self.held.drain(..=i).collect();
            let text = String::from_utf8_lossy(&line[..i]);
            let shown = pezate_i18n::tr_line(self.lang, KEYED, &text);
            self.inner.write_all(shown.as_bytes())?;
            self.inner.write_all(b"\n")?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Drop for Lines<'_> {
    fn drop(&mut self) {
        if !self.held.is_empty() {
            let _ = self.inner.write_all(&self.held);
        }
        let _ = self.inner.flush();
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The entry of the first-time setup: `pezate` with no arguments, and
//! `pezate setup`.
//!
//! Until the setup is done, plain `pezate` starts it. As the person's own
//! uid this command does only these things: look at the done mark
//! ([`MARKER`], with lstat, never opened), check that standard input and
//! output are terminals, show the language menu, write the chosen
//! language's name to the person's own language file
//! ([`crate::language`]; never as root), show the fixed notice in the
//! chosen language, and execute sudo once:
//!
//! ```text
//! /usr/bin/sudo -k -- /usr/libexec/pezate/pezate-setup-root <lang>
//! ```
//!
//! In a locale that is not UTF-8
//! ([`crate::language::Locale::not_utf8`]) the menu names are ASCII
//! ([`LANG_NAMES_ASCII`]) and this
//! command's lines after it are English ([`screens_lang`]); the chosen
//! language is still written and passed on.
//!
//! The exec is done with an empty environment except a checked `TERM`.
//! It talks to no AI, uses no network, reads no key and does not read
//! the configuration.
//! Run as root (a root shell, or `sudo pezate`), it executes the same
//! root launcher directly, without sudo.
//!
//! Written from sudo(8) (`-k`: ignore cached credentials and leave none
//! behind for the command run; `--`: the end of sudo's options; sudo
//! closes descriptors above 2 by default) and sudoers(5) (`env_reset`;
//! the environment is emptied here anyway, so a host whose sudoers keeps
//! more variables still passes none of this user's).
//!
//! Once the setup is done, `pezate setup` on a terminal is the way to
//! choose the display language again ([`rechoose`]): it shows the same
//! menu, writes the name, and says in that language that a configuration
//! exists. It runs nothing as root and changes nothing else.
//!
//! Everything that decides or builds something is a plain function here;
//! the one call that replaces the process is behind [`Exec`]
//! (`setup_exec.rs` holds the real one), so tests never reach it.

use std::ffi::{OsStr, OsString};
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use pezate_i18n::Lang;

/// The done mark: written by `pezate-config-apply` (as root, mode 0644)
/// once a configuration was really applied, by hand or by the setup.
pub const MARKER: &str = "/etc/pezate/polkit-applied";
/// sudo, by its fixed path; `PATH` is not searched.
pub const SUDO: &str = "/usr/bin/sudo";
/// The root launcher of the setup, by its fixed path.
pub const SETUP_ROOT: &str = "/usr/libexec/pezate/pezate-setup-root";

/// The language values, in the order of the menu (1 to 8). The root
/// launcher accepts exactly these.
pub const LANGS: &[&str] = &["en", "zh", "fr", "de", "es", "ja", "ko", "other"];
/// The menu's names for [`LANGS`], in the same order: the English name,
/// then the language's own name in brackets. The own names are written
/// as escapes so that this source stays ASCII; the bytes printed are
/// pinned in `the_language_menu_prints_each_own_name`.
pub const LANG_NAMES: &[&str] = &[
    "English",
    "Chinese (\u{4e2d}\u{6587})",
    "French (Fran\u{e7}ais)",
    "German (Deutsch)",
    "Spanish (Espa\u{f1}ol)",
    "Japanese (\u{65e5}\u{672c}\u{8a9e})",
    "Korean (\u{d55c}\u{ad6d}\u{c5b4})",
    "Other",
];
/// [`LANG_NAMES`] in ASCII only, for a locale that is not UTF-8
/// ([`crate::language::Locale::not_utf8`]): the English name, then the
/// value in brackets. Same order and numbers.
pub const LANG_NAMES_ASCII: &[&str] = &[
    "English",
    "Chinese (zh)",
    "French (fr)",
    "German (de)",
    "Spanish (es)",
    "Japanese (ja)",
    "Korean (ko)",
    "Other",
];
/// How many answers the language menu takes before it stops.
pub const LANGUAGE_TRIES: usize = 3;
/// The longest answer line read from the terminal, in bytes.
const ANSWER_MAX: u64 = 64;

/// Exit status: the first-time setup is needed and was not started
/// (`setup_needed`).
pub const EXIT_SETUP_NEEDED: u8 = 5;
/// Exit status: `pezate setup` found the done mark, before sudo
/// (`setup_already_done`). Nothing was run or written.
pub const EXIT_SETUP_ALREADY_DONE: u8 = 6;

/// Standard error, exit [`EXIT_SETUP_NEEDED`]: the setup is needed but
/// standard input or output is not a terminal. sudo is not run.
pub const NOT_A_TERMINAL_LINE: &str = "pezate: first-time setup is not done; run pezate in a \
     terminal (or edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply)";
/// Standard output, exit [`EXIT_SETUP_ALREADY_DONE`]: `pezate setup`
/// with the done mark present. The same text as the root launcher and
/// `pezate-config-apply --from-setup` print.
pub const ALREADY_DONE_LINE: &str = "pezate: a configuration already exists; to change it, \
     edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply";
/// Standard output, before sudo is executed: the fixed notice. The way
/// by hand is in it because sudo's own refusal comes after this
/// process is gone.
pub const NOTICE: [&str; 3] = [
    "First-time setup runs as root, in separate unprivileged parts; sudo may ask for your password once.",
    "To skip it, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply",
    "If sudo is not allowed for you, ask an administrator to run pezate.",
];
/// Standard output: the name of the language step, in its heading
/// `== Language ==`, the first line of the setup. Never translated: the
/// language is being chosen.
pub const STEP_LANGUAGE: &str = "Language";
/// Standard output: the paragraph under the heading of the language
/// step, before the menu.
pub const LANGUAGE_HEADING: &str = "pezate first-time setup. Choose a language:";
/// Standard output: the question after the menu (no line end).
pub const LANGUAGE_PROMPT: &str = "Language [1-8, Enter for 1]: ";

/// The template of [`not_started_line`].
pub const NOT_STARTED: &str = "pezate: the setup did not start: {code}; to configure by hand, \
     edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply";

/// The line on standard error when the setup cannot start: `code` is one
/// of [`STOP_CODES`]. Exit [`EXIT_SETUP_NEEDED`].
pub fn not_started_line(code: &str) -> String {
    not_started_line_in(Lang::En, code)
}

/// [`not_started_line`] in `lang`, for the codes after a language was
/// chosen.
pub fn not_started_line_in(lang: Lang, code: &str) -> String {
    pezate_i18n::subst(tr(lang, NOT_STARTED), &[("code", code)])
}

/// The line before the first question on a terminal smaller than 80x24
/// whose size is known ([`small_terminal_line`]): the size now, the size
/// needed, that the setup goes on as text, and how to get the full
/// screen. It names no command: some type the setup with sudo.
pub const SMALL_TERMINAL: &str = "The terminal is {cols} columns by {rows} rows; the full-screen \
     setup needs at least 80 by 24, so the setup continues here as text. For the full screen, \
     press Ctrl-C now (nothing has been written), make the window or pane larger, and start the \
     setup again.";

/// [`SMALL_TERMINAL`] for a terminal that did not report its size (0x0,
/// or not readable): a larger window would not help, so it says how to
/// set the size.
pub const NO_SIZE: &str = "The terminal did not report its size; the full-screen setup needs at \
     least 80 columns by 24 rows, so the setup continues here as text. For the full screen, press \
     Ctrl-C now (nothing has been written), run stty cols 80 rows 24 (or your real size), and \
     start the setup again.";

/// The line said once before the first question when the setup will be
/// text only because of the size, in `lang`: `None` when `term` (the
/// value of `TERM`) is unset, empty, `dumb` or one the launcher would
/// not pass on (text without a word, as before), and when the terminal
/// of `size` can show the full screen. A size of 0 on a side is a size
/// the terminal did not set: [`NO_SIZE`].
pub fn small_terminal_line(
    lang: Lang,
    term: Option<&str>,
    size: Option<pezate_term::Size>,
) -> Option<String> {
    let term = term.filter(|t| term_ok(t) && *t != "dumb")?;
    if pezate_term::can_full_screen(Some(term), size) {
        return None;
    }
    Some(match size.filter(|s| s.cols > 0 && s.rows > 0) {
        Some(s) => pezate_i18n::subst(
            tr(lang, SMALL_TERMINAL),
            &[("cols", &s.cols.to_string()), ("rows", &s.rows.to_string())],
        ),
        None => tr(lang, NO_SIZE).to_string(),
    })
}

/// The template of [`not_saved_line_in`].
pub const NOT_SAVED: &str = "pezate: the display language was not saved: {code}";

/// The line on standard error when the chosen language could not be
/// written to the language file, in `lang`: `code` is one of
/// [`crate::language::SAVE_CODES`]. The setup goes on all the same; the
/// next commands follow the locale.
pub fn not_saved_line_in(lang: Lang, code: &str) -> String {
    pezate_i18n::subst(tr(lang, NOT_SAVED), &[("code", code)])
}

/// [`ALREADY_DONE_LINE`] in `lang`, for `pezate setup` after a language
/// was chosen again.
pub fn already_done_line_in(lang: Lang) -> &'static str {
    tr(lang, ALREADY_DONE_LINE)
}

/// `pezate setup` with the done mark, on a terminal and not as root:
/// choose the display language again. Shows the language menu on `out`;
/// gives the chosen language to `save` (which writes the language
/// file); when that fails, says so on `err` in the chosen language with
/// the code; then prints [`ALREADY_DONE_LINE`] in the chosen language on
/// `out`. When no language is chosen, nothing is saved and the line is
/// English. The caller exits with [`EXIT_SETUP_ALREADY_DONE`] either
/// way, as `pezate setup` with the done mark always does. In a locale
/// that is not UTF-8 (`not_utf8`) the menu is ASCII
/// ([`choose_language_in`]) and the lines after it are English
/// ([`screens_lang`]); the chosen language is still saved.
pub fn rechoose(
    input: impl BufRead,
    out: &mut impl Write,
    err: &mut impl Write,
    not_utf8: bool,
    save: impl FnOnce(Lang) -> Result<(), &'static str>,
) {
    let chosen = choose_language_in(input, out, not_utf8);
    rechoose_chosen(chosen, out, err, not_utf8, save);
}

/// [`rechoose`] after the language was chosen (`chosen`, `None` when
/// none was): on the language page ([`language_on_terminal`]) or the
/// line menu ([`choose_language_in`]), as the setup itself chooses.
pub fn rechoose_chosen(
    chosen: Option<&'static str>,
    out: &mut impl Write,
    err: &mut impl Write,
    not_utf8: bool,
    save: impl FnOnce(Lang) -> Result<(), &'static str>,
) {
    let Some(tag) = chosen else {
        let _ = writeln!(out, "{ALREADY_DONE_LINE}");
        return;
    };
    let shown = screens_lang(tag, not_utf8);
    if let Err(code) = save(lang_of(tag)) {
        let _ = writeln!(err, "{}", not_saved_line_in(shown, code));
    }
    let _ = writeln!(out, "{}", already_done_line_in(shown));
}

/// The first-time setup after the language `tag` was chosen, as a
/// person: gives the chosen language to `save` (which writes the
/// language file; the setup goes on when it fails, said on `err`), then
/// prints the notice on `out`, wrapped to `columns`, in the language of
/// [`screens_lang`]: English in a locale that is not UTF-8 (`not_utf8`),
/// whatever was saved. The caller's lines after it use the same.
pub fn chosen_as_person(
    tag: &str,
    not_utf8: bool,
    columns: Option<usize>,
    out: &mut impl Write,
    err: &mut impl Write,
    save: impl FnOnce(Lang) -> Result<(), &'static str>,
) {
    let shown = screens_lang(tag, not_utf8);
    if let Err(code) = save(lang_of(tag)) {
        let _ = writeln!(err, "{}", not_saved_line_in(shown, code));
    }
    for line in notice_lines(shown, columns) {
        let _ = writeln!(out, "{line}");
    }
}

/// The fixed texts the six tables translate under `entry.`, with their
/// English text. `entry.self_name` is each language's own name, which
/// [`LANG_NAMES`] shows in brackets. The lines before a language is
/// chosen (the menu, its question, and the lines of [`Entry`] other than
/// the setup) stay English; the line of [`small_terminal_line`], said
/// before the menu, is in the display language the caller finds (the
/// person's language file or the locale).
pub const KEYED: &[(&str, &str)] = &[
    ("entry.self_name", "English"),
    ("entry.notice_1", NOTICE[0]),
    ("entry.notice_2", NOTICE[1]),
    ("entry.notice_3", NOTICE[2]),
    ("entry.not_started", NOT_STARTED),
    ("entry.not_saved", NOT_SAVED),
    ("entry.already_done", ALREADY_DONE_LINE),
    ("entry.small", SMALL_TERMINAL),
    ("entry.no_size", NO_SIZE),
];

/// The ASCII texts each translation keeps as they are (checked by the
/// tests with `pezate_i18n::check_keyed`).
pub const VERBATIM: &[&str] = &[
    "pezate:",
    "sudo",
    "/etc/pezate/pezate.toml",
    "sudo pezate-config-apply",
    "Ctrl-C",
    "stty cols 80 rows 24",
];

/// The fixed text `english` (one of [`KEYED`]) in `lang`.
pub fn tr(lang: Lang, english: &'static str) -> &'static str {
    pezate_i18n::tr_en(lang, KEYED, english)
}

/// The language of the tables for a value of [`LANGS`]; English for any
/// other value.
pub fn lang_of(tag: &str) -> Lang {
    Lang::from_tag(tag).unwrap_or(Lang::En)
}

/// [`NOTICE`] in `lang`.
pub fn notice(lang: Lang) -> [&'static str; 3] {
    NOTICE.map(|l| tr(lang, l))
}

/// The lines printed for [`notice`] on a terminal of `columns` columns
/// (`None` when it cannot tell): each of its three sentences is a
/// paragraph, after an empty line, wrapped by `pezate_i18n::wrap` to
/// `pezate_i18n::wrap_width(columns)`; the command is never broken. A
/// sentence that ends with the command to type shows the command on a
/// line of its own, indented by four, after an empty line.
pub fn notice_lines(lang: Lang, columns: Option<usize>) -> Vec<String> {
    let width = pezate_i18n::wrap_width(columns);
    let mut out = Vec::new();
    for l in notice(lang) {
        out.push(String::new());
        match KEEP_WHOLE.iter().find_map(|c| {
            l.strip_suffix(c)
                .map(|head| (head.trim_end_matches(' '), *c))
        }) {
            Some((head, command)) if !head.is_empty() => {
                out.extend(pezate_i18n::wrap(head, width, KEEP_WHOLE));
                out.push(String::new());
                out.push(format!("    {command}"));
            }
            _ => out.extend(pezate_i18n::wrap(l, width, KEEP_WHOLE)),
        }
    }
    out
}

/// The commands with spaces that a wrapped line never breaks.
pub const KEEP_WHOLE: &[&str] = &["sudo pezate-config-apply"];

/// The codes of [`not_started_line`].
pub const STOP_CODES: &[&str] = &[
    "no_language",
    "sudo_not_found",
    "sudo_unsafe",
    "setup_root_not_found",
    "setup_root_unsafe",
    "exec_failed",
];

/// What [`marker`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// A regular file owned by root, not a link.
    Done,
    /// Not there (lstat said `ENOENT`), or there but not a regular file
    /// of root (a link, another type or owner). The root launcher looks
    /// at the mark again as root.
    NotDone,
    /// lstat failed for another reason, such as `EACCES` when
    /// `/etc/pezate` is not searchable by this user: whether the setup
    /// is done cannot be told from here. Plain `pezate` then prints the
    /// usage as before (it must not offer a setup that may be done);
    /// `pezate setup` goes on to the launcher, which checks as root.
    Unknown,
}

/// Look at the done mark with lstat only: the link itself, never what it
/// points to, and never its contents. `owner` is root's uid (0) outside
/// tests.
pub fn marker(path: &Path, owner: u32) -> Mark {
    mark_of(
        std::fs::symlink_metadata(path)
            .map(|m| (m.file_type().is_file(), m.uid()))
            .map_err(|e| e.kind()),
        owner,
    )
}

/// [`marker`] from what lstat answered: whether it is a regular file and
/// its owner, or the kind of error.
pub fn mark_of(lstat: Result<(bool, u32), std::io::ErrorKind>, owner: u32) -> Mark {
    match lstat {
        Ok((true, uid)) if uid == owner => Mark::Done,
        Ok(_) => Mark::NotDone,
        Err(std::io::ErrorKind::NotFound) => Mark::NotDone,
        Err(_) => Mark::Unknown,
    }
}

/// What the entry does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// Plain `pezate` with the mark, or when the mark could not be looked
    /// at ([`Mark::Unknown`]): as before, `no command` and the usage text,
    /// exit 2.
    Usage,
    /// `pezate setup` with the mark: [`ALREADY_DONE_LINE`], exit
    /// [`EXIT_SETUP_ALREADY_DONE`]. On a terminal and not as root, the
    /// language menu comes first ([`rechoose`]).
    AlreadyDone,
    /// No mark, no terminal: [`NOT_A_TERMINAL_LINE`], exit
    /// [`EXIT_SETUP_NEEDED`].
    NotATerminal,
    /// No mark, a terminal: the language menu, then the exec.
    Setup,
}

/// Decide what the entry does. `typed_setup`: the command was `pezate
/// setup`; otherwise it was `pezate` with no arguments. `terminal`: both
/// standard input and standard output are terminals.
pub fn decide(typed_setup: bool, mark: Mark, terminal: bool) -> Entry {
    match (mark, typed_setup, terminal) {
        (Mark::Done | Mark::Unknown, false, _) => Entry::Usage,
        (Mark::Done, true, _) => Entry::AlreadyDone,
        (Mark::NotDone, _, false) | (Mark::Unknown, true, false) => Entry::NotATerminal,
        (Mark::NotDone, _, true) | (Mark::Unknown, true, true) => Entry::Setup,
    }
}

/// The names of the language menu: [`LANG_NAMES_ASCII`] when the locale
/// is not UTF-8 (`not_utf8`), [`LANG_NAMES`] otherwise.
pub fn lang_names(not_utf8: bool) -> &'static [&'static str] {
    if not_utf8 {
        LANG_NAMES_ASCII
    } else {
        LANG_NAMES
    }
}

/// The language of this run's screens after `tag` (one of [`LANGS`]) was
/// chosen: English when the locale is not UTF-8 (`not_utf8`), so that
/// every byte written is ASCII; the chosen language otherwise. What is
/// saved is always the chosen language.
pub fn screens_lang(tag: &str, not_utf8: bool) -> Lang {
    if not_utf8 {
        Lang::En
    } else {
        lang_of(tag)
    }
}

/// The language for one answer: `1` to `8`, or an empty answer for 1.
pub fn parse_language(answer: &str) -> Option<&'static str> {
    let a = answer.trim_matches([' ', '\t', '\r', '\n']);
    if a.is_empty() {
        return LANGS.first().copied();
    }
    let n: usize = match a.as_bytes() {
        [d @ b'1'..=b'8'] => usize::from(d - b'0'),
        _ => return None,
    };
    LANGS.get(n - 1).copied()
}

/// The language menu: up to [`LANGUAGE_TRIES`] answers. `None` at the end
/// of input, on a read error, or after that many wrong answers.
pub fn choose_language(input: impl BufRead, out: &mut impl Write) -> Option<&'static str> {
    choose_language_in(input, out, false)
}

/// [`choose_language`], with the names of [`lang_names`] (ASCII when the
/// locale is not UTF-8, `not_utf8`).
pub fn choose_language_in(
    mut input: impl BufRead,
    out: &mut impl Write,
    not_utf8: bool,
) -> Option<&'static str> {
    // The heading, the paragraph, the menu and the question, an empty
    // line between each.
    let _ = writeln!(out, "== {STEP_LANGUAGE} ==\n\n{LANGUAGE_HEADING}\n");
    for (i, name) in lang_names(not_utf8).iter().enumerate() {
        let _ = writeln!(out, "  {}) {name}", i + 1);
    }
    let _ = writeln!(out);
    for _ in 0..LANGUAGE_TRIES {
        let _ = write!(out, "{LANGUAGE_PROMPT}");
        let _ = out.flush();
        let mut line = Vec::new();
        match input.by_ref().take(ANSWER_MAX).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => {
                let _ = writeln!(out);
                return None;
            }
            Ok(_) => {}
        }
        let lang = if line.ends_with(b"\n") {
            std::str::from_utf8(&line).ok().and_then(parse_language)
        } else {
            // Too long, or the input ended inside the line: drop the rest
            // of the line, then count it as a wrong answer.
            let mut rest = Vec::new();
            let _ = input.by_ref().take(4096).read_until(b'\n', &mut rest);
            None
        };
        if let Some(l) = lang {
            return Some(l);
        }
    }
    None
}

/// The first line of the help of the language page. English: the
/// language is being chosen.
pub const LANGUAGE_HELP: &str = "The language of the setup screens and of the AI's texts.";
/// The title on the band of the language page.
pub const SETUP_TITLE: &str = "pezate setup";

/// The language menu as a full-screen page on `dev`: the languages of
/// [`LANG_NAMES`] with the cursor on the first, as Enter alone takes the
/// first in line form ([`choose_language`]). The answer goes through
/// [`parse_language`] as the number typed there. What was typed before
/// the page was shown is dropped by the page.
///
/// `None` when the full-screen mode cannot be entered (the terminal is
/// then as it was, and the caller asks in line form). `Some(None)` when
/// the person stopped or the terminal ended: no language. In every
/// case the terminal is back in its modes on return.
pub fn language_page<D: pezate_term::Device>(dev: D) -> Option<Option<&'static str>> {
    language_page_in(dev, false)
}

/// [`language_page`], with the names of [`lang_names`] (ASCII when the
/// locale is not UTF-8, `not_utf8`).
pub fn language_page_in<D: pezate_term::Device>(
    dev: D,
    not_utf8: bool,
) -> Option<Option<&'static str>> {
    use pezate_setup_screen::{Block, Choice, Form, Page, Picked};
    let mut form = Form::enter(dev, pezate_i18n::Lang::En, SETUP_TITLE, &[]).ok()?;
    let page = Page {
        step: STEP_LANGUAGE.to_string(),
        body: vec![Block::Own(LANGUAGE_HEADING.to_string())],
        help: LANGUAGE_HELP.to_string(),
    };
    let choices: Vec<Choice> = lang_names(not_utf8)
        .iter()
        .map(|name| Choice {
            label: (*name).to_string(),
            detail: Vec::new(),
        })
        .collect();
    let picked = match form.radio(&page, &choices, 0, None) {
        Ok(Picked::Choice(n)) => parse_language(&(n + 1).to_string()),
        Ok(Picked::Key) | Err(_) => None,
    };
    // Back to lines before the notice and sudo's own prompt.
    let left = form.to_lines().is_ok();
    drop(form);
    Some(picked.filter(|_| left))
}

/// [`language_page`] on the terminal of standard input and output, when
/// it can show pages: `term` (the value of `TERM`) is one the launcher
/// passes on ([`term_ok`]) and not `dumb`, and the terminal is at least
/// 80x24. `None` otherwise: the caller asks in line form. `not_utf8`:
/// as [`language_page_in`].
pub fn language_on_terminal(term: Option<&str>, not_utf8: bool) -> Option<Option<&'static str>> {
    use pezate_term::Device;
    let term = term.filter(|t| term_ok(t));
    let mut dev = pezate_term::Tty::stdio().ok()?;
    if !pezate_term::can_full_screen(term, dev.size()) {
        return None;
    }
    language_page_in(dev, not_utf8)
}

/// `TERM` is passed on only when it is `[A-Za-z0-9._+-]{1,64}` (the root
/// launcher's own rule); otherwise it is dropped.
pub fn term_ok(t: &str) -> bool {
    (1..=64).contains(&t.len())
        && t.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

/// sudo's arguments after `argv[0]` (which is [`SUDO`]).
pub fn sudo_args(lang: &'static str) -> [&'static str; 4] {
    ["-k", "--", SETUP_ROOT, lang]
}

/// An environment: names and values, nothing else is set.
pub type Env = Vec<(&'static str, OsString)>;

/// The whole environment given to sudo: `TERM` when [`term_ok`], and
/// nothing else.
pub fn sudo_env(term: Option<&OsStr>) -> Env {
    term.and_then(OsStr::to_str)
        .filter(|t| term_ok(t))
        .map(|t| vec![("TERM", OsString::from(t))])
        .unwrap_or_default()
}

/// The environment given to the root launcher when this command already
/// runs as root (no sudo in between): `TERM` as [`sudo_env`], and each of
/// `SUDO_UID`, `SUDO_GID` and `SUDO_USER` that is set, exactly as it is
/// (byte for byte, even when only some are set or one is malformed).
/// They are not checked or dropped here: the launcher checks them against
/// the password database and refuses a partial or wrong set
/// (`sudo_env_mismatch`), which a person can see and fix, where dropping
/// them would silently run the setup as if root had typed it. When none
/// is set, none is passed. The person they name ends up only in an
/// informational line of `pezate-config-apply`'s record; it grants
/// nothing.
pub fn root_env(term: Option<&OsStr>, sudo: [Option<&OsStr>; 3]) -> Env {
    let mut env = sudo_env(term);
    for (name, value) in ["SUDO_UID", "SUDO_GID", "SUDO_USER"].into_iter().zip(sudo) {
        if let Some(v) = value {
            env.push((name, v.to_os_string()));
        }
    }
    env
}

/// The paths the entry uses; [`Paths::production`] outside tests.
#[derive(Debug, Clone)]
pub struct Paths {
    /// [`MARKER`].
    pub marker: PathBuf,
    /// [`SUDO`].
    pub sudo: PathBuf,
    /// [`SETUP_ROOT`].
    pub setup_root: PathBuf,
    /// The uid that must own them: root.
    pub owner: u32,
}

impl Paths {
    /// The real paths, owned by root.
    pub fn production() -> Paths {
        Paths {
            marker: MARKER.into(),
            sudo: SUDO.into(),
            setup_root: SETUP_ROOT.into(),
            owner: 0,
        }
    }
}

/// Before a program is run as root: with lstat (a link is refused, not
/// followed), it must be a regular file owned by `owner` that neither
/// group nor others can write. Otherwise `missing` when it is not there,
/// `unsafe_` for anything else.
///
/// Best effort: the directories above the file are not checked, and the
/// file can change between this check and the exec. It stops the plain
/// mistakes (a launcher a user can write, a link left in place); the
/// protection itself is that `/usr/bin` and `/usr/libexec/pezate` are
/// root's, and the launcher checks its own argv and environment.
pub fn check_program(
    path: &Path,
    owner: u32,
    missing: &'static str,
    unsafe_: &'static str,
) -> Result<(), &'static str> {
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(missing),
        Err(_) => return Err(unsafe_),
    };
    if m.file_type().is_file() && m.uid() == owner && m.mode() & 0o022 == 0 {
        Ok(())
    } else {
        Err(unsafe_)
    }
}

/// The one call that replaces this process. It returns only when the
/// exec failed.
pub trait Exec {
    /// Execute `program` with `argv[0]` = `program`, the arguments
    /// `args` and exactly the environment `env`.
    fn exec(
        &mut self,
        program: &Path,
        args: &[&str],
        env: &[(&'static str, OsString)],
    ) -> std::io::Error;
}

/// What [`launch`] reads from this process's environment.
#[derive(Debug, Default, Clone)]
pub struct Caller {
    /// The effective uid is root.
    pub root: bool,
    /// `TERM`.
    pub term: Option<std::ffi::OsString>,
    /// `SUDO_UID`, `SUDO_GID`, `SUDO_USER` (used only when root).
    pub sudo: [Option<std::ffi::OsString>; 3],
}

/// Check the programs and execute: as a person, sudo with [`sudo_args`]
/// and [`sudo_env`]; as root, the root launcher with `<lang>` and
/// [`root_env`]. Returns the code of [`not_started_line`] when a check
/// fails or the exec does.
pub fn launch(
    lang: &'static str,
    caller: &Caller,
    paths: &Paths,
    exec: &mut impl Exec,
) -> &'static str {
    let root = check_program(
        &paths.setup_root,
        paths.owner,
        "setup_root_not_found",
        "setup_root_unsafe",
    );
    if let Err(code) = root {
        return code;
    }
    if caller.root {
        let [u, g, n] = &caller.sudo;
        let env = root_env(
            caller.term.as_deref(),
            [u.as_deref(), g.as_deref(), n.as_deref()],
        );
        exec.exec(&paths.setup_root, &[lang], &env);
        return "exec_failed";
    }
    if let Err(code) = check_program(&paths.sudo, paths.owner, "sudo_not_found", "sudo_unsafe") {
        return code;
    }
    // [`sudo_args`], with the launcher's path the one checked above (the
    // same constant outside tests).
    let Some(p) = paths.setup_root.to_str() else {
        return "setup_root_unsafe";
    };
    let [k, end, _, l] = sudo_args(lang);
    exec.exec(
        &paths.sudo,
        &[k, end, p, l],
        &sudo_env(caller.term.as_deref()),
    );
    "exec_failed"
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    /// The start of a line about the locale; the menu shows none.
    const LOCALE_LINE_GONE: &str = "The locale is not UTF-8";

    /// One exec: the program, its arguments, its environment.
    type Call = (PathBuf, Vec<String>, Env);

    /// An [`Env`] from text.
    fn env_of(v: &[(&'static str, &str)]) -> Env {
        v.iter().map(|(n, x)| (*n, OsString::from(x))).collect()
    }

    #[derive(Default)]
    struct Fake {
        calls: Vec<Call>,
    }

    impl Exec for Fake {
        fn exec(
            &mut self,
            program: &Path,
            args: &[&str],
            env: &[(&'static str, OsString)],
        ) -> std::io::Error {
            self.calls.push((
                program.to_path_buf(),
                args.iter().map(|s| s.to_string()).collect(),
                env.to_vec(),
            ));
            std::io::Error::other("not in tests")
        }
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir(name: &str) -> Dir {
        let d =
            std::env::temp_dir().join(format!("pezate-cli-setup-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn me(d: &Path) -> u32 {
        std::fs::metadata(d).unwrap().uid()
    }

    fn file(p: &Path, mode: u32) {
        std::fs::write(p, b"x").unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Paths in a test directory, the launcher and sudo in place and
    /// owned by the test's user.
    fn paths(d: &Path) -> Paths {
        let p = Paths {
            marker: d.join("polkit-applied"),
            sudo: d.join("sudo"),
            setup_root: d.join("pezate-setup-root"),
            owner: me(d),
        };
        file(&p.sudo, 0o4755);
        file(&p.setup_root, 0o755);
        p
    }

    fn os(s: &str) -> Option<OsString> {
        Some(OsString::from(s))
    }

    #[test]
    fn production_paths_are_the_fixed_ones() {
        let p = Paths::production();
        assert_eq!(p.marker, Path::new("/etc/pezate/polkit-applied"));
        assert_eq!(p.sudo, Path::new("/usr/bin/sudo"));
        assert_eq!(
            p.setup_root,
            Path::new("/usr/libexec/pezate/pezate-setup-root")
        );
        assert_eq!(p.owner, 0);
    }

    #[test]
    fn sudo_argv_is_closed() {
        for l in LANGS {
            assert_eq!(
                sudo_args(l),
                ["-k", "--", "/usr/libexec/pezate/pezate-setup-root", *l]
            );
        }
        assert_eq!(LANGS.len(), LANG_NAMES.len());
        assert_eq!(LANGS.len(), 8);
    }

    #[test]
    fn the_exec_gets_the_constant_argv_and_only_term() {
        let d = dir("argv");
        let p = paths(&d.0);
        let mut f = Fake::default();
        let caller = Caller {
            root: false,
            term: os("xterm-256color"),
            sudo: [os("1000"), os("1000"), os("alice")],
        };
        assert_eq!(launch("ja", &caller, &p, &mut f), "exec_failed");
        assert_eq!(f.calls.len(), 1);
        let (prog, args, env) = &f.calls[0];
        assert_eq!(prog, &p.sudo);
        assert_eq!(args, &["-k", "--", p.setup_root.to_str().unwrap(), "ja"]);
        assert_eq!(env, &env_of(&[("TERM", "xterm-256color")]));
    }

    #[test]
    fn the_environment_for_sudo_is_term_or_nothing() {
        assert!(sudo_env(None).is_empty());
        for bad in [
            "",
            "xterm\u{1b}[0m",
            "a b",
            "x;rm",
            &"x".repeat(65),
            "t\u{e9}rm",
        ] {
            assert!(sudo_env(Some(OsStr::new(bad))).is_empty(), "{bad:?}");
        }
        for good in ["xterm", "screen.xterm-256color", "vt100+x", &"x".repeat(64)] {
            assert_eq!(sudo_env(Some(OsStr::new(good))), env_of(&[("TERM", good)]));
        }
        use std::os::unix::ffi::OsStrExt;
        assert!(sudo_env(Some(OsStr::from_bytes(b"\xff"))).is_empty());
    }

    #[test]
    fn as_root_the_launcher_is_run_directly() {
        let d = dir("root");
        let mut p = paths(&d.0);
        // sudo is not needed, so not looked at.
        std::fs::remove_file(&p.sudo).unwrap();
        p.sudo = d.0.join("missing");
        let mut f = Fake::default();
        let caller = Caller {
            root: true,
            term: os("linux"),
            sudo: [os("1000"), os("1001"), os("alice")],
        };
        assert_eq!(launch("en", &caller, &p, &mut f), "exec_failed");
        let (prog, args, env) = &f.calls[0];
        assert_eq!(prog, &p.setup_root);
        assert_eq!(args, &["en"]);
        assert_eq!(
            env,
            &env_of(&[
                ("TERM", "linux"),
                ("SUDO_UID", "1000"),
                ("SUDO_GID", "1001"),
                ("SUDO_USER", "alice"),
            ])
        );
    }

    #[test]
    fn as_root_sudo_variables_pass_as_they_are_when_any_is_set() {
        let o = |s: &'static str| Some(OsStr::new(s));
        // Whole and plain.
        assert_eq!(
            root_env(None, [o("1000"), o("1000"), o("bob")]),
            env_of(&[
                ("SUDO_UID", "1000"),
                ("SUDO_GID", "1000"),
                ("SUDO_USER", "bob")
            ])
        );
        // Malformed values go on unchanged: the launcher refuses them
        // (sudo_env_mismatch) rather than this command dropping them.
        for (u, g, n) in [
            ("-1", "1000", "bob"),
            ("1000", "", "bob"),
            ("1000", "1000", "bob smith"),
            ("1000", "1000", "LD_PRELOAD=x"),
            ("12345678901", "1", "bob"),
        ] {
            assert_eq!(
                root_env(None, [o(u), o(g), o(n)]),
                env_of(&[("SUDO_UID", u), ("SUDO_GID", g), ("SUDO_USER", n)])
            );
        }
        // A partial set goes on as it is.
        assert_eq!(
            root_env(None, [o("1"), None, o("b")]),
            env_of(&[("SUDO_UID", "1"), ("SUDO_USER", "b")])
        );
        assert_eq!(
            root_env(None, [None, o("5"), None]),
            env_of(&[("SUDO_GID", "5")])
        );
        // Byte for byte, also when not UTF-8.
        let raw = OsStr::from_bytes(b"b\xffx");
        assert_eq!(
            root_env(None, [None, None, Some(raw)]),
            vec![("SUDO_USER", raw.to_os_string())]
        );
        // None set: none passed; TERM still follows its own rule.
        assert!(root_env(None, [None, None, None]).is_empty());
        assert_eq!(
            root_env(Some(OsStr::new("xterm")), [None, None, None]),
            env_of(&[("TERM", "xterm")])
        );
    }

    #[test]
    fn as_root_a_partial_set_reaches_the_launcher() {
        let d = dir("partial");
        let p = paths(&d.0);
        let mut f = Fake::default();
        let caller = Caller {
            root: true,
            term: None,
            sudo: [os("1000"), None, None],
        };
        assert_eq!(launch("en", &caller, &p, &mut f), "exec_failed");
        assert_eq!(f.calls[0].2, env_of(&[("SUDO_UID", "1000")]));
    }

    #[test]
    fn sudo_missing_or_unsafe_refuses_before_any_exec() {
        let d = dir("sudo");
        let p = paths(&d.0);
        let caller = Caller::default();
        let mut f = Fake::default();
        std::fs::remove_file(&p.sudo).unwrap();
        assert_eq!(launch("en", &caller, &p, &mut f), "sudo_not_found");
        file(&p.sudo, 0o4757);
        assert_eq!(launch("en", &caller, &p, &mut f), "sudo_unsafe");
        std::fs::remove_file(&p.sudo).unwrap();
        file(&p.sudo, 0o4775);
        assert_eq!(launch("en", &caller, &p, &mut f), "sudo_unsafe");
        std::fs::remove_file(&p.sudo).unwrap();
        std::os::unix::fs::symlink(&p.setup_root, &p.sudo).unwrap();
        assert_eq!(launch("en", &caller, &p, &mut f), "sudo_unsafe");
        std::fs::remove_file(&p.sudo).unwrap();
        std::fs::create_dir(&p.sudo).unwrap();
        assert_eq!(launch("en", &caller, &p, &mut f), "sudo_unsafe");
        let mut other = p.clone();
        std::fs::remove_dir(&p.sudo).unwrap();
        file(&p.sudo, 0o4755);
        other.owner = other.owner.wrapping_add(1);
        assert_eq!(launch("en", &caller, &other, &mut f), "setup_root_unsafe");
        assert!(f.calls.is_empty());
    }

    #[test]
    fn launcher_missing_or_unsafe_refuses_before_any_exec() {
        let d = dir("launcher");
        let p = paths(&d.0);
        let mut f = Fake::default();
        for root in [false, true] {
            let caller = Caller {
                root,
                ..Caller::default()
            };
            std::fs::remove_file(&p.setup_root).unwrap();
            assert_eq!(launch("en", &caller, &p, &mut f), "setup_root_not_found");
            file(&p.setup_root, 0o757);
            assert_eq!(launch("en", &caller, &p, &mut f), "setup_root_unsafe");
            std::fs::remove_file(&p.setup_root).unwrap();
            std::os::unix::fs::symlink(&p.sudo, &p.setup_root).unwrap();
            assert_eq!(launch("en", &caller, &p, &mut f), "setup_root_unsafe");
            std::fs::remove_file(&p.setup_root).unwrap();
            file(&p.setup_root, 0o755);
        }
        assert!(f.calls.is_empty());
    }

    #[test]
    fn the_done_mark_counts_only_as_a_regular_file_of_its_owner() {
        let d = dir("mark");
        let p = paths(&d.0);
        let owner = p.owner;
        assert_eq!(marker(&p.marker, owner), Mark::NotDone);
        file(&p.marker, 0o644);
        assert_eq!(marker(&p.marker, owner), Mark::Done);
        assert_eq!(marker(&p.marker, owner.wrapping_add(1)), Mark::NotDone);
        // A link to a good mark is not followed.
        let link = d.0.join("link");
        std::os::unix::fs::symlink(&p.marker, &link).unwrap();
        assert_eq!(marker(&link, owner), Mark::NotDone);
        let sub = d.0.join("dir");
        std::fs::create_dir(&sub).unwrap();
        assert_eq!(marker(&sub, owner), Mark::NotDone);
        // Never read: an unreadable mark still counts.
        std::fs::set_permissions(&p.marker, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(marker(&p.marker, owner), Mark::Done);
    }

    #[test]
    fn only_a_missing_mark_is_not_done_and_other_errors_are_unknown() {
        use std::io::ErrorKind;
        assert_eq!(mark_of(Err(ErrorKind::NotFound), 0), Mark::NotDone);
        // EACCES, as when /etc/pezate is 0750 and this user is not in
        // its group.
        assert_eq!(mark_of(Err(ErrorKind::PermissionDenied), 0), Mark::Unknown);
        // Any other error (ENOTDIR, ELOOP, EIO, ...).
        for k in [
            ErrorKind::NotADirectory,
            ErrorKind::Other,
            ErrorKind::InvalidInput,
        ] {
            assert_eq!(mark_of(Err(k), 0), Mark::Unknown, "{k:?}");
        }
        assert_eq!(mark_of(Ok((true, 0)), 0), Mark::Done);
        assert_eq!(mark_of(Ok((true, 1000)), 0), Mark::NotDone);
        assert_eq!(mark_of(Ok((false, 0)), 0), Mark::NotDone);
        // A real error that is not NotFound: a path under a regular file.
        let d = dir("unknown");
        let p = paths(&d.0);
        assert_eq!(marker(&p.sudo.join("x"), p.owner), Mark::Unknown);
    }

    #[test]
    fn what_the_entry_does() {
        use Entry::*;
        use Mark::*;
        assert_eq!(decide(false, Done, true), Usage);
        assert_eq!(decide(false, Done, false), Usage);
        assert_eq!(decide(true, Done, true), AlreadyDone);
        assert_eq!(decide(true, Done, false), AlreadyDone);
        assert_eq!(decide(false, NotDone, false), NotATerminal);
        assert_eq!(decide(true, NotDone, false), NotATerminal);
        assert_eq!(decide(false, NotDone, true), Setup);
        assert_eq!(decide(true, NotDone, true), Setup);
        // The mark could not be looked at: plain `pezate` keeps the usage
        // (no menu, no sudo); `pezate setup` goes on to the launcher.
        assert_eq!(decide(false, Unknown, true), Usage);
        assert_eq!(decide(false, Unknown, false), Usage);
        assert_eq!(decide(true, Unknown, true), Setup);
        assert_eq!(decide(true, Unknown, false), NotATerminal);
    }

    #[test]
    fn the_fixed_lines() {
        assert_eq!(
            NOT_A_TERMINAL_LINE,
            "pezate: first-time setup is not done; run pezate in a terminal (or edit \
             /etc/pezate/pezate.toml and run: sudo pezate-config-apply)"
        );
        assert_eq!(
            ALREADY_DONE_LINE,
            "pezate: a configuration already exists; to change it, edit \
             /etc/pezate/pezate.toml and run: sudo pezate-config-apply"
        );
        assert_eq!(
            not_started_line("sudo_not_found"),
            "pezate: the setup did not start: sudo_not_found; to configure by hand, edit \
             /etc/pezate/pezate.toml and run: sudo pezate-config-apply"
        );
        for l in [NOT_A_TERMINAL_LINE, ALREADY_DONE_LINE]
            .iter()
            .chain(NOTICE.iter())
            .chain([LANGUAGE_HEADING, LANGUAGE_PROMPT].iter())
        {
            assert!(l.bytes().all(|b| (b' '..=b'~').contains(&b)), "{l}");
        }
        assert_ne!(EXIT_SETUP_NEEDED, EXIT_SETUP_ALREADY_DONE);
    }

    fn menu(input: &str) -> (Option<&'static str>, String) {
        let mut out = Vec::new();
        let got = choose_language(input.as_bytes(), &mut out);
        (got, String::from_utf8(out).unwrap())
    }

    #[test]
    fn the_language_menu() {
        assert_eq!(parse_language("\n"), Some("en"));
        assert_eq!(parse_language(" 6 \r\n"), Some("ja"));
        assert_eq!(parse_language("8\n"), Some("other"));
        for bad in ["0\n", "9\n", "12\n", "ja\n", "1 2\n", "\u{ff11}\n"] {
            assert_eq!(parse_language(bad), None, "{bad:?}");
        }
        let (l, out) = menu("1\n");
        assert_eq!(l, Some("en"));
        assert!(out.starts_with(&format!(
            "== Language ==\n\n{LANGUAGE_HEADING}\n\n  1) English\n"
        )));
        assert!(out.contains("  8) Other\n\nLanguage [1-8, Enter for 1]: "));
        assert!(out.contains("  1) English\n") && out.contains("  8) Other\n"));
        let (l, out) = menu("x\n7\n");
        assert_eq!(l, Some("ko"));
        assert_eq!(out.matches(LANGUAGE_PROMPT).count(), 2);
        assert_eq!(menu("x\ny\nz\n1\n").0, None);
        assert_eq!(menu("").0, None);
        assert_eq!(menu("2").0, None);
        let long = format!("{}\n3\n", "1".repeat(200));
        assert_eq!(menu(&long).0, Some("fr"));
    }

    /// The notice in every language: three paragraphs, each after one
    /// empty line, the command of the second on a line of its own
    /// (indented by four, after an empty line), no line wider than the
    /// wrap width (72 columns, or a narrower terminal's), the command
    /// never broken.
    #[test]
    fn the_notice_is_three_wrapped_paragraphs() {
        for lang in Lang::ALL {
            for (columns, w) in [(None, 72), (Some(80), 72), (Some(60), 60)] {
                let lines = notice_lines(lang, columns);
                assert_eq!(lines.iter().filter(|l| l.is_empty()).count(), 4, "{lang:?}");
                let at = lines
                    .iter()
                    .position(|l| l == "    sudo pezate-config-apply");
                assert!(at.is_some(), "{lang:?} {lines:?}");
                let at = at.unwrap();
                assert!(
                    lines[at - 1].is_empty() && lines[at + 1].is_empty(),
                    "{lang:?}"
                );
                assert!(lines[0].is_empty());
                assert!(lines
                    .windows(2)
                    .all(|p| !(p[0].is_empty() && p[1].is_empty())));
                for l in &lines {
                    assert!(pezate_i18n::width(l) <= w, "{lang:?} {w}: {l}");
                }
                assert!(
                    lines.iter().any(|l| l.contains("sudo pezate-config-apply")),
                    "{lang:?}"
                );
                // Nothing is lost but the spaces at the breaks.
                let joined: String = lines.concat().replace(' ', "");
                assert_eq!(joined, notice(lang).concat().replace(' ', ""), "{lang:?}");
            }
        }
    }

    /// The menu as printed, byte for byte: each language after English
    /// carries its own name in brackets, as UTF-8.
    #[test]
    fn the_language_menu_prints_each_own_name() {
        let (_, out) = menu("1\n");
        let mut want: Vec<u8> = Vec::new();
        want.extend_from_slice(b"== Language ==\n\n");
        want.extend_from_slice(b"pezate first-time setup. Choose a language:\n\n");
        want.extend_from_slice(b"  1) English\n");
        want.extend_from_slice(b"  2) Chinese (\xe4\xb8\xad\xe6\x96\x87)\n");
        want.extend_from_slice(b"  3) French (Fran\xc3\xa7ais)\n");
        want.extend_from_slice(b"  4) German (Deutsch)\n");
        want.extend_from_slice(b"  5) Spanish (Espa\xc3\xb1ol)\n");
        want.extend_from_slice(b"  6) Japanese (\xe6\x97\xa5\xe6\x9c\xac\xe8\xaa\x9e)\n");
        want.extend_from_slice(b"  7) Korean (\xed\x95\x9c\xea\xb5\xad\xec\x96\xb4)\n");
        want.extend_from_slice(b"  8) Other\n\n");
        want.extend_from_slice(b"Language [1-8, Enter for 1]: ");
        assert_eq!(out.as_bytes(), &want[..]);
        // Nothing invisible or direction-changing: only letters, spaces
        // and brackets.
        for name in LANG_NAMES {
            assert!(
                name.chars()
                    .all(|c| c.is_alphabetic() || c == ' ' || c == '(' || c == ')'),
                "{name}"
            );
        }
    }

    /// Each of the six tables has exactly the `entry.` keys of [`KEYED`],
    /// with the placeholders of the English text, nothing that starts
    /// with "AI>", and the paths and commands of [`VERBATIM`] as often as
    /// in English.
    #[test]
    fn every_language_has_exactly_the_entry_keys() {
        let errors = pezate_i18n::check_keyed("entry.", KEYED, VERBATIM);
        assert!(errors.is_empty(), "{errors:#?}");
        for lang in Lang::ALL {
            for (_, english) in KEYED {
                assert!(!tr(lang, english).starts_with("AI>"), "{lang:?}");
            }
        }
    }

    /// The menu's bracketed names are the tables' own names.
    #[test]
    fn the_menu_shows_each_table_s_own_name() {
        for (tag, name) in LANGS.iter().zip(LANG_NAMES) {
            let lang = lang_of(tag);
            if matches!(lang, Lang::En | Lang::Other) {
                continue;
            }
            let own = pezate_i18n::tr(lang, "entry.self_name", "");
            assert!(name.ends_with(&format!("({own})")), "{tag} {name}");
        }
    }

    /// English is unchanged; other languages translate the notice and the
    /// line after a failed start, keeping the code.
    #[test]
    fn the_notice_follows_the_language() {
        assert_eq!(notice(Lang::En), NOTICE);
        assert_eq!(notice(Lang::Other), NOTICE);
        assert_eq!(
            not_started_line_in(Lang::En, "exec_failed"),
            not_started_line("exec_failed")
        );
        for tag in ["zh", "fr", "de", "es", "ja", "ko"] {
            let lang = lang_of(tag);
            let n = notice(lang);
            for (i, line) in n.iter().enumerate() {
                assert_ne!(*line, NOTICE[i], "{tag}");
            }
            let l = not_started_line_in(lang, "exec_failed");
            assert!(l.contains("exec_failed") && l.starts_with("pezate:"), "{l}");
        }
        assert_eq!(lang_of("xx"), Lang::En);
    }

    fn page(
        script: Vec<pezate_setup_screen::fake::Step>,
    ) -> (Option<Option<&'static str>>, String, u32) {
        let (dev, shared) = pezate_setup_screen::fake::fake(script);
        let got = language_page(dev);
        let s = shared.borrow();
        (got, s.plain(), s.mode)
    }

    /// The page offers the eight languages with the cursor on English;
    /// Enter takes the row the cursor is on, as Enter alone takes the
    /// first in line form.
    #[test]
    fn the_language_page_starts_on_english_and_takes_the_cursors_row() {
        use pezate_setup_screen::fake::{key, typed, Step, COOKED};
        let (got, out, mode) = page(typed(&[key::ENTER]));
        assert_eq!(got, Some(Some("en")));
        assert_eq!(mode, COOKED);
        assert!(out.contains("> (*) English"), "{out}");
        for name in LANG_NAMES {
            assert!(out.contains(name), "{name}");
        }
        assert!(out.contains(LANGUAGE_HEADING));
        let down5: Vec<&[u8]> = vec![key::DOWN; 5];
        let (got, ..) = page(typed(&[down5.as_slice(), &[key::ENTER]].concat()));
        assert_eq!(got, Some(Some("ja")));
        let down7: Vec<&[u8]> = vec![key::DOWN; 9];
        let (got, ..) = page(typed(&[down7.as_slice(), &[key::ENTER]].concat()));
        assert_eq!(got, Some(Some("other")));
        // Typed before the page was shown: dropped.
        let (got, ..) = page(vec![
            Step::Ahead(b"\x1b[B\x1b[B\r".to_vec()),
            Step::Type(key::ENTER.to_vec()),
        ]);
        assert_eq!(got, Some(Some("en")));
    }

    /// Stopping, or the terminal going away, gives no language, and the
    /// terminal is as it was. Esc and Enter alone go on.
    #[test]
    fn the_language_page_stopped_gives_no_language() {
        use pezate_setup_screen::fake::{key, typed, COOKED};
        for script in [
            typed(&[key::CTRL_C, key::DOWN, key::ENTER]),
            typed(&[b"\x1b", key::DOWN, key::ENTER]),
            typed(&[key::CTRL_C, key::CTRL_C]),
            typed(&[key::DOWN]),
            Vec::new(),
        ] {
            let (got, _, mode) = page(script);
            assert_eq!(got, Some(None));
            assert_eq!(mode, COOKED);
        }
        let (got, ..) = page(typed(&[key::DOWN, b"\x1b", key::ENTER, key::ENTER]));
        assert_eq!(got, Some(Some("en")));
    }

    /// `TERM` unset, `dumb` or one the launcher would not pass on: the
    /// line menu, and the terminal's modes are not touched.
    #[test]
    fn the_language_page_is_not_used_without_a_terminal() {
        for not_utf8 in [false, true] {
            assert_eq!(language_on_terminal(None, not_utf8), None);
            assert_eq!(language_on_terminal(Some("dumb"), not_utf8), None);
            assert_eq!(language_on_terminal(Some("bad term"), not_utf8), None);
        }
    }

    /// The three sizes of the acceptance (too narrow, too low, no size):
    /// each gets its own line before the first question, naming the size
    /// now; with no size there is no advice to make the window larger.
    /// Nothing is said on a terminal large enough, or without a usable
    /// `TERM`.
    #[test]
    fn a_small_terminal_is_told_before_the_first_question() {
        use pezate_term::Size;
        let narrow = Size { cols: 74, rows: 48 };
        let low = Size {
            cols: 100,
            rows: 20,
        };
        let zero = Size { cols: 0, rows: 0 };
        let line = |lang, s| small_terminal_line(lang, Some("xterm"), s);
        let tail = "the full-screen setup needs at least 80 by 24, so the setup continues here \
                    as text. For the full screen, press Ctrl-C now (nothing has been written), \
                    make the window or pane larger, and start the setup again.";
        assert_eq!(
            line(Lang::En, Some(narrow)).unwrap(),
            format!("The terminal is 74 columns by 48 rows; {tail}")
        );
        assert_eq!(
            line(Lang::En, Some(low)).unwrap(),
            format!("The terminal is 100 columns by 20 rows; {tail}")
        );
        let unknown = "The terminal did not report its size; the full-screen setup needs at \
                       least 80 columns by 24 rows, so the setup continues here as text. For \
                       the full screen, press Ctrl-C now (nothing has been written), run stty \
                       cols 80 rows 24 (or your real size), and start the setup again.";
        for s in [Some(zero), Some(Size { cols: 90, rows: 0 }), None] {
            let got = line(Lang::En, s).unwrap();
            assert_eq!(got, unknown, "{s:?}");
            assert!(!got.contains("larger"), "{s:?}");
        }
        // Japanese: the table's text (the exact words live there; this
        // file is ASCII), with the size in words: yoko (columns) N keta,
        // tate (rows) N gyou; and with no size, no hirogete (make larger).
        for (s, words) in [
            (narrow, ["\u{6a2a} 74 \u{6841}", "\u{7e26} 48 \u{884c}"]),
            (low, ["\u{6a2a} 100 \u{6841}", "\u{7e26} 20 \u{884c}"]),
        ] {
            let ja = line(Lang::Ja, Some(s)).unwrap();
            let want = pezate_i18n::subst(
                pezate_i18n::tr(Lang::Ja, "entry.small", ""),
                &[("cols", &s.cols.to_string()), ("rows", &s.rows.to_string())],
            );
            assert_eq!(ja, want);
            assert_ne!(Some(&ja), line(Lang::En, Some(s)).as_ref());
            for w in words {
                assert!(ja.contains(w), "{w}: {ja}");
            }
            assert!(
                ja.contains("Ctrl-C") && ja.contains("\u{5e83}\u{3052}"),
                "{ja}"
            );
        }
        let ja = line(Lang::Ja, Some(zero)).unwrap();
        assert_eq!(ja, pezate_i18n::tr(Lang::Ja, "entry.no_size", ""));
        assert!(
            ja.contains("Ctrl-C") && ja.contains("stty cols 80 rows 24"),
            "{ja}"
        );
        assert!(!ja.contains("\u{5e83}\u{3052}"), "{ja}");
        // No command name: some type the setup with sudo.
        for s in [Some(narrow), Some(low), None] {
            for lang in [Lang::En, Lang::Ja] {
                let got = line(lang, s).unwrap();
                assert!(!got.contains("pezate") && !got.contains("sudo"), "{got}");
            }
        }
        for lang in [Lang::De, Lang::Es, Lang::Fr, Lang::Ko, Lang::Zh] {
            assert_eq!(line(lang, Some(low)), line(Lang::En, Some(low)));
            assert_eq!(line(lang, None), line(Lang::En, None));
        }
        // Large enough, or no usable TERM: nothing.
        let big = Some(Size { cols: 80, rows: 24 });
        assert_eq!(line(Lang::En, big), None);
        for term in [None, Some(""), Some("dumb"), Some("bad term")] {
            assert_eq!(
                small_terminal_line(Lang::En, term, Some(low)),
                None,
                "{term:?}"
            );
        }
    }

    /// The `entry.` keys only the Japanese table translates for now; the
    /// other five tables carry their English text.
    const ENGLISH_BUT_JA: [&str; 4] = [NOT_SAVED, ALREADY_DONE_LINE, SMALL_TERMINAL, NO_SIZE];

    /// The line when the language could not be saved keeps its code and
    /// its start in every language, and is translated in Japanese (in
    /// the other five it is English for now, [`ENGLISH_BUT_JA`]).
    #[test]
    fn the_not_saved_line_follows_the_language() {
        assert_eq!(
            not_saved_line_in(Lang::En, "language_write_failed"),
            "pezate: the display language was not saved: language_write_failed"
        );
        assert_eq!(
            not_saved_line_in(Lang::Other, "x"),
            not_saved_line_in(Lang::En, "x")
        );
        assert_eq!(already_done_line_in(Lang::En), ALREADY_DONE_LINE);
        assert_eq!(already_done_line_in(Lang::Other), ALREADY_DONE_LINE);
        for tag in ["zh", "fr", "de", "es", "ja", "ko"] {
            let lang = lang_of(tag);
            for code in crate::language::SAVE_CODES {
                let l = not_saved_line_in(lang, code);
                assert!(l.starts_with("pezate: ") && l.contains(code), "{l}");
                if lang == Lang::Ja {
                    assert_ne!(l, not_saved_line_in(Lang::En, code), "{tag}");
                } else {
                    assert!(ENGLISH_BUT_JA.contains(&NOT_SAVED));
                    assert_eq!(l, not_saved_line_in(Lang::En, code), "{tag}");
                }
            }
            let done = already_done_line_in(lang);
            if lang == Lang::Ja {
                assert_ne!(done, ALREADY_DONE_LINE, "{tag}");
            } else {
                assert!(ENGLISH_BUT_JA.contains(&ALREADY_DONE_LINE));
                assert_eq!(done, ALREADY_DONE_LINE, "{tag}");
            }
            assert!(done.starts_with("pezate: "), "{done}");
            assert!(done.contains("/etc/pezate/pezate.toml"), "{done}");
            assert!(done.ends_with("sudo pezate-config-apply"), "{done}");
        }
    }

    /// What `rechoose` saved and wrote, for the answers `input` and a
    /// `save` that answers `result`.
    fn rechosen(input: &str, result: Result<(), &'static str>) -> (Option<Lang>, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut saved = None;
        rechoose(input.as_bytes(), &mut out, &mut err, false, |l| {
            saved = Some(l);
            result
        });
        (
            saved,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    }

    /// Choosing again: the menu, the name saved, then the line in the
    /// chosen language. Nothing else is run.
    #[test]
    fn choosing_the_language_again() {
        let (saved, out, err) = rechosen("6\n", Ok(()));
        assert_eq!(saved, Some(Lang::Ja));
        assert!(
            out.starts_with(&format!("== {STEP_LANGUAGE} ==\n\n{LANGUAGE_HEADING}\n")),
            "{out}"
        );
        assert!(out.ends_with(&format!("{}\n", already_done_line_in(Lang::Ja))));
        assert!(!out.contains(ALREADY_DONE_LINE));
        assert!(err.is_empty());
        // English and "other" show the English line; "other" is saved as
        // chosen and written as en by the language module.
        let (saved, out, _) = rechosen("\n", Ok(()));
        assert_eq!(saved, Some(Lang::En));
        assert!(out.ends_with(&format!("{ALREADY_DONE_LINE}\n")));
        let (saved, out, _) = rechosen("8\n", Ok(()));
        assert_eq!(saved, Some(Lang::Other));
        assert!(out.ends_with(&format!("{ALREADY_DONE_LINE}\n")));
        assert_eq!(crate::language::name_of(Lang::Other), "en");
    }

    /// No language chosen: nothing is saved and the line is English.
    #[test]
    fn choosing_no_language_saves_nothing() {
        for input in ["", "x\ny\nz\n", "9\n"] {
            let (saved, out, err) = rechosen(input, Ok(()));
            assert_eq!(saved, None, "{input:?}");
            assert!(out.ends_with(&format!("{ALREADY_DONE_LINE}\n")), "{out}");
            assert!(err.is_empty());
        }
    }

    /// A language that could not be saved is told on standard error in
    /// the chosen language, and the line still follows.
    #[test]
    fn a_failed_save_is_told_and_the_line_still_follows() {
        let (saved, out, err) = rechosen("3\n", Err("language_dir_untrusted"));
        assert_eq!(saved, Some(Lang::Fr));
        assert_eq!(
            err,
            format!(
                "{}\n",
                not_saved_line_in(Lang::Fr, "language_dir_untrusted")
            )
        );
        assert!(out.ends_with(&format!("{}\n", already_done_line_in(Lang::Fr))));
    }

    /// The locale of `lang` alone (`LANG`; `LC_ALL` and `LC_MESSAGES`
    /// unset).
    fn locale_of(lang: Option<&str>) -> crate::language::Locale {
        crate::language::Locale {
            lc_all: None,
            lc_messages: None,
            lang: lang.map(OsString::from),
        }
    }

    /// In a locale that is not UTF-8 the menu has the ASCII names, in the
    /// same order and numbers, and no line about the locale.
    #[test]
    fn the_language_menu_in_a_locale_that_is_not_utf8() {
        assert!(locale_of(Some("en_US.ISO-8859-1")).not_utf8());
        let mut out = Vec::new();
        let got = choose_language_in("6\n".as_bytes(), &mut out, true);
        assert_eq!(got, Some("ja"));
        let want = "== Language ==\n\n\
             pezate first-time setup. Choose a language:\n\n  \
             1) English\n  2) Chinese (zh)\n  3) French (fr)\n  \
             4) German (de)\n  5) Spanish (es)\n  6) Japanese (ja)\n  \
             7) Korean (ko)\n  8) Other\n\n\
             Language [1-8, Enter for 1]: ";
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text, want);
        assert!(!text.contains(LOCALE_LINE_GONE));
        assert_eq!(LANG_NAMES_ASCII.len(), LANG_NAMES.len());
        for (ascii, own) in LANG_NAMES_ASCII.iter().zip(LANG_NAMES) {
            assert!(ascii.is_ascii(), "{ascii}");
            // The same English name first.
            assert_eq!(ascii.split(" (").next(), own.split(" (").next());
        }
    }

    /// With a UTF-8 locale, no locale or C, the menu is exactly as
    /// before: the own names and no line.
    #[test]
    fn the_language_menu_is_unchanged_in_other_locales() {
        for lang in [Some("ja_JP.UTF-8"), None, Some("C"), Some("POSIX")] {
            let not_utf8 = locale_of(lang).not_utf8();
            assert!(!not_utf8, "{lang:?}");
            let mut out = Vec::new();
            let got = choose_language_in("6\n".as_bytes(), &mut out, not_utf8);
            assert_eq!(got, Some("ja"));
            let (_, before) = menu("6\n");
            assert_eq!(String::from_utf8(out).unwrap(), before, "{lang:?}");
            assert!(!before.contains(LOCALE_LINE_GONE));
            assert_eq!(screens_lang("ja", not_utf8), Lang::Ja);
        }
    }

    /// The first-time setup in a temporary home with `LANG` of
    /// ISO-8859-1: Japanese is chosen and saved as `ja`, and everything
    /// written up to the exec is ASCII, in English.
    #[test]
    fn the_setup_in_a_locale_that_is_not_utf8_saves_and_stays_english() {
        use crate::language::{read, save_as_person, Places};
        let d = dir("not-utf8");
        let home = d.0.join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
        let uid = std::fs::metadata(&home).unwrap().uid();
        if uid == 0 {
            // Root has no language file: nothing to try.
            return;
        }
        let passwd = d.0.join("passwd");
        std::fs::write(
            &passwd,
            format!(
                "root:x:0:0:root:/root:/bin/sh\nperson:x:{uid}:{uid}::{}:/bin/sh\n",
                home.display()
            ),
        )
        .unwrap();
        let places = Places {
            passwd: &passwd,
            uid,
            root: uid.wrapping_add(1).max(1),
        };
        let not_utf8 = locale_of(Some("en_US.ISO-8859-1")).not_utf8();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let tag = choose_language_in("6\n".as_bytes(), &mut out, not_utf8).unwrap();
        assert_eq!(tag, "ja");
        chosen_as_person(tag, not_utf8, Some(80), &mut out, &mut err, |l| {
            save_as_person(&places, l)
        });
        let shown = screens_lang(tag, not_utf8);
        assert_eq!(shown, Lang::En);
        let _ = writeln!(err, "{}", not_started_line_in(shown, "exec_failed"));
        assert_eq!(read(&places), Some(Lang::Ja));
        let text = String::from_utf8(out).unwrap();
        assert!(text.is_ascii(), "{text}");
        assert!(text.contains("  6) Japanese (ja)\n"), "{text}");
        assert!(!text.contains(LOCALE_LINE_GONE), "{text}");
        for line in notice_lines(Lang::En, Some(80)) {
            assert!(text.contains(&line), "{line}");
        }
        let err = String::from_utf8(err).unwrap();
        assert!(err.is_ascii(), "{err}");
        assert_eq!(err, format!("{}\n", not_started_line("exec_failed")));
        // A failed save is told in English too.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        chosen_as_person("ja", true, None, &mut out, &mut err, |_| {
            Err("language_dir_untrusted")
        });
        assert_eq!(
            String::from_utf8(err).unwrap(),
            format!(
                "{}\n",
                not_saved_line_in(Lang::En, "language_dir_untrusted")
            )
        );
        assert!(out.is_ascii());
        // In a UTF-8 locale the notice follows the chosen language.
        let (mut out, mut err) = (Vec::new(), Vec::new());
        chosen_as_person("ja", false, None, &mut out, &mut err, |_| Ok(()));
        let text = String::from_utf8(out).unwrap();
        for line in notice_lines(Lang::Ja, None) {
            assert!(text.contains(&line), "{line}");
        }
        assert!(err.is_empty());
    }

    /// Choosing again in a locale that is not UTF-8: the chosen language
    /// is saved, and the menu and the line after it are ASCII, with no
    /// line about the locale.
    #[test]
    fn choosing_again_in_a_locale_that_is_not_utf8() {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut saved = None;
        rechoose("6\n".as_bytes(), &mut out, &mut err, true, |l| {
            saved = Some(l);
            Err("language_dir_untrusted")
        });
        assert_eq!(saved, Some(Lang::Ja));
        let out = String::from_utf8(out).unwrap();
        assert!(out.is_ascii(), "{out}");
        assert!(!out.contains(LOCALE_LINE_GONE), "{out}");
        assert!(out.ends_with(&format!("{ALREADY_DONE_LINE}\n")), "{out}");
        assert_eq!(
            String::from_utf8(err).unwrap(),
            format!(
                "{}\n",
                not_saved_line_in(Lang::En, "language_dir_untrusted")
            )
        );
    }

    /// The page in a locale that is not UTF-8: the ASCII names and no
    /// line about the locale; every byte written is ASCII.
    #[test]
    fn the_language_page_in_a_locale_that_is_not_utf8() {
        use pezate_setup_screen::fake::{key, typed};
        let down5: Vec<&[u8]> = vec![key::DOWN; 5];
        let (dev, shared) =
            pezate_setup_screen::fake::fake(typed(&[down5.as_slice(), &[key::ENTER]].concat()));
        let got = language_page_in(dev, true);
        assert_eq!(got, Some(Some("ja")));
        let s = shared.borrow();
        assert!(s.out.is_ascii());
        let plain = s.plain();
        for name in LANG_NAMES_ASCII {
            assert!(plain.contains(name), "{name}");
        }
        assert!(plain.contains(LANGUAGE_HEADING), "{plain}");
        assert!(!plain.contains(LOCALE_LINE_GONE), "{plain}");
        drop(s);
        // Not asked for: the own names, as before.
        let (got, plain, _) = page(typed(&[key::ENTER]));
        assert_eq!(got, Some(Some("en")));
        assert!(!plain.contains(LOCALE_LINE_GONE));
        assert!(plain.contains(LANG_NAMES[5]));
    }
}

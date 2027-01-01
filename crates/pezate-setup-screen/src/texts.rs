// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed texts of the pages: key hints, the question before
//! stopping, the notice of a terminal too small, and the help. English
//! is the master; the tables of pezate-i18n hold them under `screen.`
//! (Japanese is translated; the other tables hold the English text
//! until they are). The names of the keys are the same in every
//! language.

use pezate_i18n::Lang;

/// Under a page with one choice to make, from which Esc does not go
/// back.
pub const KEYS_RADIO: &str = "Up/Down Choose  Enter Next  ? Help  Ctrl-C Stop";

/// Under a page with one choice to make, from which Esc goes back one
/// page ([`crate::Form::set_back`]).
pub const KEYS_RADIO_BACK: &str = "Up/Down Choose  Enter Next  Esc Back  ? Help  Ctrl-C Stop";

/// Under a page with boxes to check, from which Esc does not go back.
pub const KEYS_CHECKS: &str = "Up/Down Move  Space Check  Enter Next  ? Help  Ctrl-C Stop";

/// Under a page with boxes to check from which Esc goes back one page.
pub const KEYS_CHECKS_BACK: &str =
    "Up/Down Move  Space Check  Enter Next  Esc Back  ? Help  Ctrl-C Stop";

/// Under a page with a field (`?` is a character there), from which
/// Esc does not go back.
pub const KEYS_FIELD: &str = "Type the answer  Enter Next  F1 Help  Ctrl-C Stop";

/// Under a page with a field from which Esc goes back one page.
pub const KEYS_FIELD_BACK: &str = "Type the answer  Enter Next  Esc Back  F1 Help  Ctrl-C Stop";

/// Under a page that is only read.
pub const KEYS_READ: &str = "Enter Next  ? Help  Ctrl-C Stop";

/// Under the help.
pub const KEYS_HELP: &str = "Enter Back  Esc Back  PgUp/PgDn Scroll";

/// The one question before the setup stops, after Ctrl-C (or Esc on a
/// page from which Esc does not go back).
pub const STOP_QUESTION: &str =
    "Stop the setup? Nothing has been written. Your answers so far are not kept.";
/// Its first choice, where the cursor starts.
pub const STOP_KEEP: &str = "Keep going";
/// Its second choice.
pub const STOP_STOP: &str = "Stop the setup";

/// Alone on the screen while the terminal is smaller than 80x24.
pub const TOO_SMALL: &str = "The terminal is too small: the setup needs 80x24. Make the \
     window larger, or run: TERM=dumb pezate setup";

/// The band's name of the help.
pub const HELP_TITLE: &str = "Help";

/// The help: moving and choosing.
pub const HELP_KEYS: &str = "Up and Down move between the choices. In a list with ( ) the \
     choice the cursor is on is the one chosen. In a list with [ ] Space checks and unchecks \
     the choice under the cursor. Enter goes on.";

/// The help: reading to the end first.
pub const HELP_END: &str = "PgUp and PgDn scroll. Enter acts only after the end of the page \
     was shown; before that it scrolls.";

/// The help: stopping.
pub const HELP_STOP: &str = "Ctrl-C stops the setup after one question; nothing is written.";

/// The help: going back.
pub const HELP_BACK: &str = "Esc goes back one screen and keeps your answers. After the facts \
     were sent, going back drops the AI service's answer, and the facts must be sent again. They \
     can be sent again up to 3 times in one setup, also counting a new try after a refused API \
     key.";

/// The help: what is typed and pasted.
pub const HELP_SECRET: &str = "The API key itself is never shown: each character appears as *. \
     Pasted text is taken as text, never as keys.";

/// After the `*` of a secret field (and a space) when they do not fit
/// in it: how many characters were typed.
pub const FIELD_COUNT: &str = "({n} characters)";

/// The help: the line form.
pub const HELP_PLAIN: &str = "To use the setup in plain lines (for example with a screen \
     reader), stop and run: TERM=dumb pezate setup";

/// The lines of the help, after the line of the page's own step.
pub const HELP: &[&str] = &[
    HELP_KEYS,
    HELP_END,
    HELP_STOP,
    HELP_BACK,
    HELP_SECRET,
    HELP_PLAIN,
];

/// The key of each fixed text, and its English text: the texts the six
/// tables hold under `screen.`.
pub const KEYED: &[(&str, &str)] = &[
    ("screen.keys_radio", KEYS_RADIO),
    ("screen.keys_radio_back", KEYS_RADIO_BACK),
    ("screen.keys_checks", KEYS_CHECKS),
    ("screen.keys_checks_back", KEYS_CHECKS_BACK),
    ("screen.keys_field", KEYS_FIELD),
    ("screen.keys_field_back", KEYS_FIELD_BACK),
    ("screen.keys_read", KEYS_READ),
    ("screen.keys_help", KEYS_HELP),
    ("screen.stop_question", STOP_QUESTION),
    ("screen.stop_keep", STOP_KEEP),
    ("screen.stop_stop", STOP_STOP),
    ("screen.too_small", TOO_SMALL),
    ("screen.help_title", HELP_TITLE),
    ("screen.help_keys", HELP_KEYS),
    ("screen.help_end", HELP_END),
    ("screen.help_stop", HELP_STOP),
    ("screen.help_back", HELP_BACK),
    ("screen.help_secret", HELP_SECRET),
    ("screen.help_plain", HELP_PLAIN),
    ("screen.field_count", FIELD_COUNT),
];

/// The ASCII texts each translation keeps as they are, as often as the
/// English text has them: the names of the keys, the size and the
/// command (checked by the tests with `pezate_i18n::check_keyed`).
pub const VERBATIM: &[&str] = &[
    "Up/Down",
    "Space",
    "Enter",
    "PgUp",
    "PgDn",
    "F1",
    "Ctrl-C",
    "Esc",
    "( )",
    "[ ]",
    "80x24",
    "TERM=dumb pezate setup",
];

/// The commands with spaces that a wrapped line never breaks.
pub const KEEP_WHOLE: &[&str] = &["TERM=dumb pezate setup"];

/// The fixed text `english` (one of [`KEYED`]) in `lang`; English for
/// `en`, `other` and any text that is not keyed.
pub fn tr(lang: Lang, english: &'static str) -> &'static str {
    pezate_i18n::tr_en(lang, KEYED, english)
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate dashboard [--plain] [--interval <seconds>] [--socket <path>]`:
//! the state of this server on one screen, read only.
//!
//! # What it reads
//!
//! Only what `pezate status` and `pezate list` read: the executor's
//! `status` and `list` answers on its admin socket, one connection at a
//! time and each closed before the next is opened, and this command's
//! own reads of the collector's status file, of systemd's view of the
//! fetcher's and the scanner's units, of the planner's warnings and of
//! the configuration's hash ([`Source::local`]). Reading and opening a
//! procedure never send `show` (which hands out an approval record and
//! leaves `approval_issued` in the audit log): opening a procedure shows
//! what `pezate status <plan_id>` shows, from a new `status` answer. No
//! new request kind and no new fact: a value neither command has is not
//! shown. Only `a` in an open procedure that waits for its first
//! approval asks for `show`, once, through the functions of `pezate
//! approve` ([`approve`]); the signed entries of the Menu ask, in the
//! same way, for the record of their command (`show_second`,
//! `show_rollback`, `show_keep`).
//!
//! This module writes no file but two. With [`Start::save_language`],
//! when the person has no language file and the screens are in English
//! or Japanese, the first page asks for the display language once, in
//! both, with the choice on the one shown now, and the language chosen
//! there with Enter is written as the setup writes it
//! ([`crate::language::save_as_person`]; never as root, nothing on
//! Esc). In any other language, and in a locale that is not UTF-8
//! ([`crate::language::Locale::first_page_allowed`]; the caller gives no
//! `save_language` then), nothing is asked or written. With a
//! [`write_out::Writer`], a stored
//! hand-off chosen in the Menu can be written out as files, after a
//! folder typed and a yes in line form, by the functions of `pezate
//! hand-off` (the one writer, as the person's own uid; never as root).
//! It runs nothing as root and never runs sudo. The first
//! approval of a plan and its rejection can be done from the screen when
//! the `pezate` command gives a [`approve::Decider`] ([`run_with`]): the
//! plan is read in full on the screen, and the decision is asked in line
//! form, after the terminal was given back, with the checks, the
//! question and the signature of `pezate approve` and the request of
//! `pezate reject`. The Menu (`m`, [`menu`]) offers, with the same
//! [`menu::Commands`], `pause`, `resume` and `check` (each after a `y`
//! in line form), and the views of `list`, `integrity`, `audit` and
//! `audit --planner`, each with the request and the text of its
//! command, and, with a [`signed::Signer`], the manual rollback and the
//! keep of the plan chosen ([`signed`]), each read to the end, asked and
//! signed in line form with the functions of `pezate rollback` and
//! `pezate keep`, and, with a [`second::Seconder`], the second approval
//! of a plan in `awaiting_second` ([`second`]), each marked step asked
//! in turn, with the functions of `pezate approve --dangerous` (any
//! answer but a yes only goes back there). Everything else that needs
//! root is shown as one line to type after leaving the screen.
//!
//! # Line form or full screen
//!
//! [`form`]: with `--plain`, when standard input or standard output is
//! not a terminal, when `TERM` is unset, empty or `dumb`, the command
//! prints the line form once and ends, with the exit status of `pezate
//! status`: what `pezate status` prints, then the procedures as `pezate
//! list` prints them and, for each one waiting for approval, the line to
//! type ([`line_form`]). On a terminal smaller than 80x24 it does the
//! same, with the line of [`small_line`] both before and after it: at the
//! start, so that the reason comes first; at the end, so that it is
//! still on the screen after a long state.
//!
//! Otherwise the full screen of [`run`], drawn with pezate-term: five
//! panes (Server, Flow, Waiting for approval, Apply and rollback, Recent
//! events) and a line of keys. It is read again every
//! [`INTERVAL_DEFAULT`] seconds, or `--interval` from [`INTERVAL_MIN`] to
//! [`INTERVAL_MAX`]; a read is never begun before the one before it
//! ended, and `r` reads at once (at most once a second). Every value is
//! escaped by pezate-render, as the command line does, before it reaches
//! the screen; the frame is ASCII (`+`, `-`, `|`, `->`), whatever the
//! locale. Each state has its label (`OK`, `WARN`, `STOP`, `-` for no
//! value), never a colour, and the pane in use is marked with `>`
//! before its title. The one colour is that of the pane in use
//! ([`App::set_colour`]): its top line and its side lines in cyan and
//! its title in bold (its bottom line is the next pane's top line and
//! stays as it is); every marked part is followed by the reset of all
//! attributes, and the terminal is reset whenever it is given back.
//! With `NO_COLOR` ([`colour_allowed`]) there is no colour and no bold,
//! only `>`. The time at the bottom right is the date and time of the
//! last good read, in UTC (`updated 2027-01-15 08:00:05Z`); when the
//! line of keys leaves no room for the word, the time alone.
//!
//! On 24 rows the panes have 8 rows (Server and Flow, side by side), 5
//! (Waiting for approval), 3 (Apply and rollback) and 2 (Recent events).
//! Flow has one line for each part, with times as `HH:MMZ` (today, UTC)
//! or `MM-DD HH:MMZ`; a unit that never ran is `-`, one whose result is
//! not `success` is `STOP`. The two warnings the planner of this version
//! always gives are not a `WARN`: a `Notes:` line names them
//! ([`NOTE_WARNINGS`]). Every other warning is shown by its code only,
//! with `STOP` ([`STOP_WARNINGS`]) before `WARN`, and a line that says
//! where to read it in full (`pezate status`). When a procedure waiting
//! for approval does not fit on one row, each has two rows from the
//! start (its packages on the second) under a one-row header. The chosen
//! procedure is kept by its id from one read to the next. After a failed
//! read every pane but Recent events is marked `(not current)` and the
//! values of the last good read are put under `Values from that read:`;
//! before any good read the lists say `- no data`, never that nothing
//! waits.
//!
//! Keys: `q`, Ctrl+C, Ctrl+Z and Ctrl+\
//! end; `r` reads again now; Tab and Shift+Tab move between the panes;
//! Up, Down (also `k`, `j`), PgUp, PgDn, Home and End (also `g`, `G`)
//! move inside the pane; Enter opens the procedure chosen in the Waiting
//! for approval pane or in the Apply and rollback pane; `m` opens the
//! Menu; `?` shows the help. No key changes the state of anything: in
//! an open procedure waiting for its first approval, `a` reads it in
//! full and `x` rejects it, and both end in a question in line form
//! that only `y` answers; `pause`, `resume`, the rollback, the keep and
//! the second approval are only in the Menu, and each ends in such a
//! question too.
//!
//! Recent events are only what this screen saw change between two
//! reads; they are kept in memory and are gone when it ends.
//!
//! The executor's answers of this version have no count of CVEs and no
//! restore method: the screen shows neither.
//!
//! The fixed texts (frame titles, headings, sentences, the help, the
//! lines of keys) are shown in the display language `pezate` gives
//! ([`run_with`]), from the tables of `pezate-i18n` ([`KEYED`], [`t`]);
//! a language with no text shows English. The values stay as they are
//! in every language: ids, hashes, package and unit names, paths,
//! codes, state names, times, commands and the labels `OK`, `WARN` and
//! `STOP`; so do the key letters, the text of `pezate status` in an
//! open plan (in the Server pane only its executor, protection level,
//! pause and rejection lines are translated), the executor's errors,
//! and the line form (`--plain`).
//!
//! Terminal behaviour is pezate-term's (ECMA-48, the xterm control
//! sequences document, termios(3), console_codes(4)).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pezate_i18n::Lang;
use pezate_ipc::{AdminRequest, ExecStatus, PlanStatus, State};
use pezate_render::heading as h;
use pezate_render::ident;
use pezate_term::{Device, Event, Key, Look, Mark, Size, Term, Text, MIN_SIZE};
use serde_json::Value;

use crate::status::collector::Collector;
use crate::status::planner;
use crate::status::units::{self, Units};
use crate::status::{self as st};

/// The usage of `pezate dashboard`.
pub const USAGE: &str =
    "usage: pezate dashboard [--plain] [--interval <seconds>] [--socket <path>]";

/// The options `pezate dashboard` takes.
pub const OPTIONS: &[&str] = &["--plain", "--interval", "--socket"];

/// Seconds between two reads without `--interval`.
pub const INTERVAL_DEFAULT: u64 = 5;
/// The shortest `--interval`: the executor serves at most three admin
/// connections of one uid at a time, and this screen must not keep one
/// of them busy.
pub const INTERVAL_MIN: u64 = 2;
/// The longest `--interval`.
pub const INTERVAL_MAX: u64 = 60;
/// The shortest time between two reads asked for with `r`.
pub const REFRESH_MIN: Duration = Duration::from_secs(1);
/// How many recent events are kept in memory.
pub const EVENTS_KEPT: usize = 100;

/// The first and last line of the line form on a terminal smaller than
/// 80x24 whose size is known: the size now, the size needed, and the
/// next step.
pub const SMALL_LINE: &str = "The terminal is {cols} columns by {rows} rows; the live view needs at least 80 by 24. Make the window or pane larger and run pezate dashboard again.";
/// [`SMALL_LINE`] for a terminal that did not report its size (0x0, or
/// not readable): a larger window would not help, so it says how to set
/// the size.
pub const NO_SIZE_LINE: &str = "The terminal did not report its size; the live view needs at least 80 columns by 24 rows. Run stty cols 80 rows 24 (or your real size), then pezate dashboard again.";

/// The key and English text of the lines of this module that the tables
/// of `pezate-i18n` carry (under `dash.`, with those of [`approve::KEYED`]),
/// but the lines of the help ([`HELP_LINES`], [`HELP_APPROVE`]). The
/// values in them (ids, codes, state names, times, the labels `OK`,
/// `WARN` and `STOP`, commands) stay as they are in every language.
pub const KEYED: &[(&str, &str)] = &[
    ("dash.small", SMALL_LINE),
    ("dash.no_size", NO_SIZE_LINE),
    ("dash.too_small", TOO_SMALL),
    ("dash.t_server", T_SERVER),
    ("dash.t_flow", T_FLOW),
    ("dash.t_waiting", T_WAITING),
    ("dash.t_waiting_unread", T_WAITING_UNREAD),
    ("dash.t_hand_offs", T_HAND_OFFS),
    ("dash.t_apply", T_APPLY),
    ("dash.t_events", T_EVENTS),
    ("dash.t_help", T_HELP),
    ("dash.t_plan", T_PLAN),
    ("dash.more", MORE),
    ("dash.not_current", NOT_CURRENT),
    ("dash.keys_main", KEYS_MAIN),
    ("dash.keys_back", KEYS_BACK),
    ("dash.updated", UPDATED),
    ("dash.legend", LEGEND),
    ("dash.not_read", NOT_READ),
    ("dash.last_good", LAST_GOOD),
    ("dash.never_good", NEVER_GOOD),
    ("dash.from_that_read", FROM_THAT_READ),
    ("dash.details", DETAILS),
    ("dash.notes", NOTES),
    ("dash.note_not_narrowed", NOTE_NOT_NARROWED),
    ("dash.note_sending", NOTE_SENDING),
    ("dash.no_data", NO_DATA),
    ("dash.warnings", WARNINGS),
    ("dash.chain", CHAIN),
    ("dash.collector", COLLECTOR),
    ("dash.planner", PLANNER),
    ("dash.executor", EXECUTOR),
    ("dash.scanner", SCANNER),
    ("dash.newest_plan", NEWEST_PLAN),
    ("dash.no_plan_yet", NO_PLAN_YET),
    ("dash.next", NEXT),
    ("dash.next_fetch", NEXT_FETCH),
    ("dash.next_scan", NEXT_SCAN),
    ("dash.counts", COUNTS),
    ("dash.h_packages", H_PACKAGES),
    ("dash.h_expires", H_EXPIRES),
    ("dash.h_state", H_STATE),
    ("dash.no_waiting", NO_WAITING),
    ("dash.first_fill", FIRST_FILL),
    ("dash.no_applying", NO_APPLYING),
    ("dash.no_events", NO_EVENTS),
    ("dash.ev_new", EV_NEW),
    ("dash.ev_state", EV_STATE),
    ("dash.ev_gone", EV_GONE),
    ("dash.ev_warn_on", EV_WARN_ON),
    ("dash.ev_warn_off", EV_WARN_OFF),
    ("dash.ev_lost", EV_LOST),
    ("dash.ev_back", EV_BACK),
    ("dash.packages", PACKAGES),
    ("dash.open_approve", OPEN_APPROVE),
    ("dash.open_second", OPEN_SECOND),
    ("dash.open_reject", OPEN_REJECT),
    ("dash.open_keys", OPEN_KEYS),
    ("dash.open_menu", OPEN_MENU),
    ("dash.open_changed", OPEN_CHANGED),
    ("dash.open_gone", OPEN_GONE),
    ("dash.unit_running_since", h::UNIT_RUNNING_SINCE),
    ("dash.unit_never_ran", h::UNIT_NEVER_RAN),
    ("dash.unit_now", h::UNIT_NOW),
    ("dash.unit_unknown", h::UNIT_UNKNOWN),
    ("dash.unit_failed", h::UNIT_FAILED),
    // The head of `pezate status` in the Server pane: the more exact
    // texts first, as the first text whose form fits is used.
    ("dash.head_paused_itself", HEAD_PAUSED_ITSELF),
    ("dash.head_paused", HEAD_PAUSED),
    ("dash.head_rejected", HEAD_REJECTED),
    ("dash.head_executor", HEAD_EXECUTOR),
    ("dash.head_level_none", HEAD_LEVEL_NONE),
    ("dash.head_level", HEAD_LEVEL),
];

/// The ASCII words each translation of [`KEYED`] keeps as they are.
pub const VERBATIM: &[&str] = &[
    "pezate dashboard",
    "stty cols 80 rows 24",
    "80",
    "24",
    "pezate status",
    "OK  WARN  STOP",
    "->",
    "yes",
    "reset",
    "ssh-keygen",
    "--plain",
];

/// `english` (a text of [`KEYED`], [`HELP_LINES`] or [`HELP_APPROVE`])
/// in `lang`; `english` itself when it is none of them.
pub fn t(lang: Lang, english: &'static str) -> &'static str {
    match KEYED
        .iter()
        .chain(HELP_LINES)
        .chain(HELP_APPROVE)
        .find(|(_, en)| *en == english)
    {
        Some((key, _)) => pezate_i18n::tr(lang, key, english),
        None => english,
    }
}

/// An event of the approval, the rejection, the rollback or the keep
/// screens ([`approve::KEYED`], [`signed::KEYED`]) in `lang`.
fn event_text(lang: Lang, english: &'static str) -> &'static str {
    let a = approve::t(lang, english);
    if a != english {
        return a;
    }
    pezate_i18n::tr_en(lang, signed::KEYED, english)
}

/// The line the line form starts and ends with on a terminal of `size`
/// too small for the screen, in `lang`: [`SMALL_LINE`] with the size, or
/// [`NO_SIZE_LINE`] when the size is not known or is 0 on a side (the
/// terminal did not set it).
pub fn small_line(lang: pezate_i18n::Lang, size: Option<Size>) -> String {
    match size.filter(|s| s.cols > 0 && s.rows > 0) {
        Some(s) => pezate_i18n::subst(
            pezate_i18n::tr_en(lang, KEYED, SMALL_LINE),
            &[("cols", &s.cols.to_string()), ("rows", &s.rows.to_string())],
        ),
        None => pezate_i18n::tr_en(lang, KEYED, NO_SIZE_LINE).to_string(),
    }
}
/// The one line drawn while the terminal is too small (in English; the
/// screens show it with [`t`]).
pub const TOO_SMALL: &str = "The terminal is too small: the live view needs at least 80x24. Make it larger and the screen comes back.";

const E_UNKNOWN_OPTION: &str = "unknown option";
const E_INTERVAL_VALUE: &str = "--interval needs a value";
const E_INTERVAL_RANGE: &str = "--interval is a whole number of seconds from 2 to 60";
const E_SOCKET_VALUE: &str = "--socket needs a value";
const E_TWICE: &str = "an option is given twice";
const E_ARGUMENT: &str = "dashboard takes no other argument";

const T_SERVER: &str = "Server";
const T_FLOW: &str = "Flow";
const T_WAITING: &str = "Waiting for approval ({n})";
const T_WAITING_UNREAD: &str = "Waiting for approval";
/// Under the plans waiting for approval, while the last read lists a
/// hand-off in `stored` and the Menu offers them: how many, and where
/// they are (they are not plans to approve, so not in the list).
const T_HAND_OFFS: &str = "Prepared for you to run: {n}. Press m to open them.";
const T_APPLY: &str = "Apply and rollback";
const T_EVENTS: &str = "Recent events (seen by this screen)";
const T_HELP: &str = "Help";
const T_PLAN: &str = "Plan {plan_id}";
const MORE: &str = "more";
const NOT_CURRENT: &str = "not current";
const KEYS_MAIN: &str = "q Quit  Enter Open  Tab Pane  m Menu  ? Help";
const KEYS_BACK: &str = "q Back  Up Down PgUp PgDn Scroll  ? Help";
/// The title of the page that asks for the display language
/// ([`App::ask_language`]). It and the other texts of that page are in
/// English and Japanese, each English line with its Japanese line under
/// it: no language was chosen yet, and these two are the ones offered.
pub const LANGUAGE_TITLE: &str = "Language / \u{8a00}\u{8a9e}";
/// The first line of the language page: what is chosen, and how to
/// change it later.
pub const LANGUAGE_HEADING: &str =
    "Choose the language of the pezate screens. To change it later, run pezate setup.";
/// [`LANGUAGE_HEADING`] in Japanese, the line under it.
pub const LANGUAGE_HEADING_JA: &str = "pezate \u{306e}\u{753b}\u{9762}\u{306b}\u{4f7f}\u{3046}\u{8a00}\u{8a9e}\u{3092}\u{9078}\u{3093}\u{3067}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}\u{5f8c}\u{3067}\u{5909}\u{3048}\u{308b}\u{306b}\u{306f} pezate setup \u{3092}\u{5b9f}\u{884c}\u{3057}\u{307e}\u{3059}\u{3002}";
/// The line under the choices of the language page.
pub const LANGUAGE_LATER: &str =
    "Esc: decide later. Nothing is saved, and you are asked again next time.";
/// [`LANGUAGE_LATER`] in Japanese, the line under it.
pub const LANGUAGE_LATER_JA: &str = "Esc: \u{5f8c}\u{3067}\u{6c7a}\u{3081}\u{307e}\u{3059}\u{3002}\u{4f55}\u{3082}\u{4fdd}\u{5b58}\u{305b}\u{305a}\u{3001}\u{6b21}\u{306b}\u{958b}\u{3044}\u{305f}\u{3068}\u{304d}\u{306b}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{305f}\u{305a}\u{306d}\u{307e}\u{3059}\u{3002}";
/// The line of keys of the language page, in both languages.
pub const KEYS_LANGUAGE: &str =
    "Up/Down Choose \u{9078}\u{3076}  Enter Save \u{4fdd}\u{5b58}  Esc Later \u{5f8c}\u{3067}";
/// The languages the dashboard offers, each by its own name: English
/// and Japanese in this version. A person whose display language is
/// another one is not asked ([`language_offered`]).
pub const LANGUAGE_CHOICES: [(Lang, &str); 2] = [
    (Lang::En, "English"),
    (Lang::Ja, "\u{65e5}\u{672c}\u{8a9e}"),
];

/// Where `lang` is in [`LANGUAGE_CHOICES`]: the choice the language page
/// starts on when the screens are shown in `lang`. `None` for a
/// language the page does not offer: the page is then not shown and
/// nothing is saved, so that the locale's language, when a later version
/// has its texts, is not held back by a file naming English.
pub fn language_offered(lang: Lang) -> Option<usize> {
    LANGUAGE_CHOICES.iter().position(|(l, _)| *l == lang)
}

const UPDATED: &str = "updated {time}";
const LEGEND: &str = "OK  WARN  STOP  - no data";
const NOT_READ: &str = "The executor could not be read:";
const LAST_GOOD: &str = "Last good read: {time}";
const NEVER_GOOD: &str = "Last good read: none";
const FROM_THAT_READ: &str = "Values from that read:";
const DETAILS: &str = "More: m, then Details";
const NOTES: &str = "Notes: {names} (see m, Details)";
const NOTE_NOT_NARROWED: &str = "network not narrowed";
const NOTE_SENDING: &str = "data goes to an AI";
const NO_DATA: &str = "- no data";
const WARNINGS: &str = "Warnings: {n}";
const CHAIN: &str = "Collector -> Planner -> Executor";
const COLLECTOR: &str = "Collector";
const PLANNER: &str = "Planner";
const EXECUTOR: &str = "Executor";
const SCANNER: &str = "Scanner";
const NEWEST_PLAN: &str = "newest {time}";
const NO_PLAN_YET: &str = "no plan yet";
const NEXT: &str = "Next:";
const NEXT_FETCH: &str = "fetch {time}";
const NEXT_SCAN: &str = "scan {time}";
const COUNTS: &str = "Waiting: {n} Applying: {m}";
const H_ID: &str = "ID";
const H_PACKAGES: &str = "PACKAGES";
const H_EXPIRES: &str = "EXPIRES";
const H_STATE: &str = "STATE";
const NO_WAITING: &str = "Nothing is waiting for approval.";
const FIRST_FILL: &str = "The first fill usually takes 2 to 3 hours. You can close this screen.";
const NO_APPLYING: &str = "Nothing is being applied or rolled back.";
const NO_EVENTS: &str = "No change seen since this screen opened.";
const EV_NEW: &str = "new plan ({state})";
const EV_STATE: &str = "state {from} -> {to}";
const EV_GONE: &str = "no longer listed";
const EV_WARN_ON: &str = "warning: {code}";
const EV_WARN_OFF: &str = "warning cleared: {code}";
const EV_LOST: &str = "the executor could not be read";
const EV_BACK: &str = "the executor is read again";
const PACKAGES: &str = "Packages: {summary}";
const OPEN_APPROVE: &str = "To read it in full and approve it, leave this screen and type:";
const OPEN_SECOND: &str = "It waits for its second stage. The command below shows only the marked steps, one at a time; any answer other than yes rejects the whole plan. To go on, leave this screen and type:";
const OPEN_REJECT: &str = "To reject it, type:";
/// How to go on in an open plan that waits for its first approval, when
/// the screen offers approvals.
const OPEN_KEYS: &str = "Press a to read it in full and approve it, or x to reject it.";
/// How to go on in an open plan that waits for its second approval,
/// when the screen offers approvals.
const OPEN_MENU: &str = "It waits for its second approval. Press q, then m, and choose Second approval. To reject it, choose Reject there.";
const OPEN_CHANGED: &str =
    "This procedure changed since it was opened (now {state}). Go back and open it again.";
const OPEN_GONE: &str = "This procedure is no longer listed. Go back.";
const L_PLANS: &str = "Plans";
const L_WAITING: &str = "Waiting for approval";
const L_TYPE: &str = "To approve one, type the line under it:";
/// The head of `pezate status` while the executor paused itself
/// ([`h::paused_since_line`] with [`h::PAUSED_BY_EXECUTOR`]).
const HEAD_PAUSED_ITSELF: &str = "Paused since {time} by the executor";
/// The head of `pezate status` while paused ([`h::paused_since_line`]).
const HEAD_PAUSED: &str = "Paused since {time} by {who}";
/// [`h::approved_rejected_line`].
const HEAD_REJECTED: &str = "Approved plan {plan} was rejected by {who} at {time}";
/// The executor's line of `pezate status`.
const HEAD_EXECUTOR: &str = "Executor: {mode}";
/// The protection level's line of `pezate status`, not reported.
const HEAD_LEVEL_NONE: &str = "Protection level: not reported by the executor";
/// The protection level's line of `pezate status`.
const HEAD_LEVEL: &str = "Protection level: {value}";
/// The lines of the help, each with its key.
pub const HELP_LINES: &[(&str, &str)] = &[
    ("dash.help_keys", "Keys:"),
    ("dash.help_quit", "  q, Ctrl+C  Quit"),
    ("dash.help_read", "  r  Read again now"),
    ("dash.help_tab", "  Tab, Shift+Tab  Next or previous pane"),
    (
        "dash.help_move",
        "  Up, Down, PgUp, PgDn, Home, End  Move in the pane",
    ),
    (
        "dash.help_enter",
        "  Enter  Open the procedure chosen in Waiting for approval or in Apply and rollback",
    ),
    (
        "dash.help_menu",
        "  m  Menu: what can be done with the chosen plan and with this server",
    ),
    ("dash.help_help", "  ?  This help"),
    (
        "dash.help_filter",
        "In All plans, f chooses the state of the plans listed.",
    ),
    (
        "dash.help_labels",
        "Status: OK fine  WARN look at it  STOP a person must check  - no value yet",
    ),
    ("dash.help_mark", "The pane in use has > before its title."),
    ("dash.help_utc", "Times are in UTC (Z)."),
    ("dash.help_read_only", HELP_READ_ONLY),
    (
        "dash.help_no_root",
        "It does not need root and never asks for it.",
    ),
    (
        "dash.help_shared",
        "Do not approve on a shared terminal or in a recorded session.",
    ),
    (
        "dash.help_plain",
        "For a screen reader, or to print the state once, use: pezate dashboard --plain",
    ),
    (
        "dash.help_reset",
        "If the terminal stays in a strange mode after pezate was stopped from outside, type: reset",
    ),
];

/// The line of the help when approvals are not offered.
const HELP_READ_ONLY: &str = "This screen only reads. Approving, rejecting and everything that needs root or a signature is done with the line it shows, typed after you leave the screen.";
/// The lines of the help in its place when they are.
pub const HELP_APPROVE: &[(&str, &str)] = &[
    ("dash.help_confirm", HELP_CONFIRM),
    (
        "dash.help_a_x",
        "In an open plan that waits for its first approval: a reads it in full here, x rejects it.",
    ),
    (
        "dash.help_last_line",
        "The approve key works only after the last line of the plan was shown (End and G go there).",
    ),
    (
        "dash.help_passphrase",
        "You then confirm with y in line form, and ssh-keygen asks for your passphrase; pezate does not read it. Nothing appears while you type.",
    ),
    (
        "dash.help_rollback_keep",
        "Second approval, Roll back this plan and Keep it as it is are in the Menu (m): read to the end, a, then y in line form and ssh-keygen, in the same way.",
    ),
    (
        "dash.help_wait",
        "Closing the screen that waits for a rollback does not stop it; the executor goes on.",
    ),
    (
        "dash.help_second",
        "In the dashboard, answering no to a step of the second approval only goes back. With pezate approve --dangerous, it rejects the whole plan.",
    ),
];

/// The first line of [`HELP_APPROVE`].
const HELP_CONFIRM: &str = "Nothing is sent until you confirm it. Anything that needs your signature leaves this screen and asks in plain text.";

/// `english` with each `{name}` replaced by its value.
fn fill(english: &str, values: &[(&str, &str)]) -> String {
    pezate_i18n::subst(english, values)
}

/// The command line of `pezate dashboard`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// `--plain`: the line form.
    pub plain: bool,
    /// Time between two reads.
    pub interval: Duration,
    /// `--socket`.
    pub socket: Option<PathBuf>,
}

/// The arguments after `dashboard`. An error for anything else than the
/// three options, each once.
pub fn parse(args: &[String]) -> Result<Options, &'static str> {
    let mut o = Options {
        plain: false,
        interval: Duration::from_secs(INTERVAL_DEFAULT),
        socket: None,
    };
    let mut seen = BTreeSet::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if !a.starts_with('-') {
            return Err(E_ARGUMENT);
        }
        if !OPTIONS.contains(&a.as_str()) {
            return Err(E_UNKNOWN_OPTION);
        }
        if !seen.insert(a.as_str()) {
            return Err(E_TWICE);
        }
        match a.as_str() {
            "--plain" => o.plain = true,
            "--interval" => {
                let v = it.next().ok_or(E_INTERVAL_VALUE)?;
                o.interval = Duration::from_secs(interval_of(v).ok_or(E_INTERVAL_RANGE)?);
            }
            _ => o.socket = Some(PathBuf::from(it.next().ok_or(E_SOCKET_VALUE)?)),
        }
    }
    Ok(o)
}

/// Seconds from 2 to 60, written in decimal digits only.
fn interval_of(v: &str) -> Option<u64> {
    if v.is_empty() || v.len() > 2 || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u64 = v.parse().ok()?;
    (INTERVAL_MIN..=INTERVAL_MAX).contains(&n).then_some(n)
}

/// How the command shows the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// The full screen ([`run`]).
    Live,
    /// The line form, once; with `narrow`, [`small_line`] at its start
    /// and at its end.
    Lines {
        /// The terminal is smaller than 80x24 (or does not tell).
        narrow: bool,
    },
}

/// The form, decided from the top: `--plain`; standard input and output
/// not both a terminal; `TERM` unset, empty or `dumb`; a size under
/// [`MIN_SIZE`] or not known (narrow); else the full screen.
pub fn form(plain: bool, terminal: bool, term: Option<&str>, size: Option<Size>) -> Form {
    if plain || !terminal || !matches!(term, Some(t) if !t.is_empty() && t != "dumb") {
        return Form::Lines { narrow: false };
    }
    if pezate_term::can_full_screen(term, size) {
        Form::Live
    } else {
        Form::Lines { narrow: true }
    }
}

/// Whether `e`, the error of a request, says the executor's socket
/// refused this user (the command line's sentence for EACCES and EPERM,
/// with the group to join): the screen is not drawn then.
pub fn access_refused(e: &str) -> bool {
    e.starts_with("cannot connect to the executor: permission denied")
}

/// What this command reads itself, as `pezate status` does.
#[derive(Debug, Clone, Default)]
pub struct Local {
    /// The collector's status file.
    pub collector: Option<Collector>,
    /// systemd's view of the fetcher's and the scanner's units.
    pub units: Units,
    /// The planner's warnings.
    pub planner: Vec<planner::Warning>,
    /// The sha256 of the configuration now.
    pub config_sha256: Option<String>,
    /// Seconds since 1970 by this machine's clock.
    pub now: Option<i64>,
}

/// Where the screen reads from. The real one asks the executor's admin
/// socket; tests give a fake.
pub trait Source {
    /// One request on a connection of its own, closed before this
    /// returns; the answer's `result`, or the command line's error text.
    fn call(&mut self, req: &AdminRequest) -> Result<Value, String>;
    /// The reads of this command itself.
    fn local(&mut self) -> Local;
    /// A uid's user name.
    fn name_of(&self, uid: u32) -> Option<String>;
    /// The reads of `pezate status` that the screen does not make at each
    /// read, for the Details page: the executor's unit when the executor
    /// could not be reached (`error`, the error of the last read), the
    /// notifier's warnings and the integrity line. Only files and
    /// systemd's view of the unit, read only; never a request to the
    /// executor. The default reads nothing.
    fn status_more(&mut self, error: Option<&str>) -> StatusMore {
        let _ = error;
        StatusMore::default()
    }
}

/// What [`Source::status_more`] read.
#[derive(Debug, Clone, Default)]
pub struct StatusMore {
    /// The executor's unit, when it was asked.
    pub service: Option<st::service::ServiceState>,
    /// The notifier's warnings.
    pub notifier: Vec<st::notifier::Warning>,
    /// The integrity part; `None` when not read (then as a missing
    /// status file).
    pub integrity: Option<crate::integrity::Integrity>,
}

/// One read.
#[derive(Debug, Clone)]
pub struct Snapshot {
    /// The executor's `status` and `list` answers, or the error.
    pub exec: Result<(ExecStatus, Vec<PlanStatus>), String>,
    /// This command's own reads.
    pub local: Local,
}

/// One read: `status`, then (only when it was answered) `list`, one
/// connection after the other, then this command's own reads.
pub fn read<S: Source>(src: &mut S) -> Snapshot {
    let local = src.local();
    let exec = (|| {
        let mut s: ExecStatus = serde_json::from_value(src.call(&AdminRequest::Status {})?)
            .map_err(|_| "bad response".to_string())?;
        st::config::add_warning(&mut s, local.config_sha256.as_deref());
        let plans: Vec<PlanStatus> =
            serde_json::from_value(src.call(&AdminRequest::List { state: None })?)
                .map_err(|_| "bad response".to_string())?;
        Ok((s, plans))
    })();
    Snapshot { exec, local }
}

/// A state's label: `OK`, `WARN`, `STOP` or `-` (no value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    /// Nothing to do.
    Ok,
    /// Worth a look.
    Warn,
    /// Stopped or not reached.
    Stop,
    /// No value read.
    None,
}

impl Label {
    /// The label's text.
    pub fn text(self) -> &'static str {
        match self {
            Label::Ok => "OK",
            Label::Warn => "WARN",
            Label::Stop => "STOP",
            Label::None => "-",
        }
    }
}

/// One change this screen saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// When it was seen, seconds since 1970.
    pub at: Option<i64>,
    /// The procedure, if it is about one.
    pub plan: Option<String>,
    /// The text, built from fixed words and escaped values.
    pub text: String,
}

/// What was last read and what was seen change.
#[derive(Debug, Clone)]
pub struct Model {
    good: Option<(ExecStatus, Vec<PlanStatus>)>,
    good_at: Option<i64>,
    failure: Option<String>,
    local: Local,
    events: VecDeque<Seen>,
    seen_active: BTreeSet<String>,
    names: BTreeMap<u32, Option<String>>,
    lang: Lang,
    search: Option<Search>,
    /// The result of the last search, the time it was seen to end.
    result: Option<(String, i64)>,
    /// A search was asked for from this screen at this time, with the
    /// plans listed then, and not seen to begin yet.
    watch: Option<(i64, BTreeSet<String>)>,
}

/// How long the result of a search for updates stays on the top line,
/// in seconds, unless a new search begins.
pub const RESULT_KEPT: i64 = 600;

/// How long, in seconds, a search is still taken as going on after the
/// last read that saw one of its units active, when none is active now
/// and its end was not seen: each unit starts the next one, and a read
/// may fall between them.
pub const SEARCH_GAP: i64 = 120;

/// The step a search for updates is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The fetcher downloads.
    Fetch,
    /// The fetcher downloads, in the first fill.
    FirstFill,
    /// The collector reads the data.
    Collect,
    /// The planner plans.
    Plan,
}

/// A search for updates this screen saw: the fetcher's, the
/// collector's and the planner's units, one after the other.
#[derive(Debug, Clone)]
struct Search {
    /// When it began, seconds since 1970.
    since: i64,
    /// The plans and hand-offs listed when it began.
    known: BTreeSet<String>,
    step: Step,
    /// The last read that saw one of its units active.
    seen_active: i64,
    /// Asked for from this screen, or chosen there while it went on:
    /// its result is shown whatever it is, a planner that did not run
    /// too. Else only a new plan or a failure is.
    watched: bool,
}

/// The step of the search that the units `u` show active now, if one
/// is; `first_fill` when the collector's first fill goes on.
fn active_step(u: &units::Units, first_fill: bool) -> Option<Step> {
    let on = |x: &Option<units::UnitLast>| x.as_ref().is_some_and(units::UnitLast::running);
    if on(&u.plan) {
        Some(Step::Plan)
    } else if on(&u.collect) {
        Some(Step::Collect)
    } else if on(&u.fetch) {
        Some(if first_fill {
            Step::FirstFill
        } else {
            Step::Fetch
        })
    } else {
        None
    }
}

/// When the active unit of `u` started (the fetcher's whole series of
/// runs in a first fill), if one is active and it is known.
fn active_since(u: &units::Units) -> Option<i64> {
    [&u.fetch, &u.collect, &u.plan]
        .into_iter()
        .flatten()
        .filter(|x| x.running())
        .filter_map(|x| x.left_inactive.or(x.started))
        .min()
}

/// Whether the units `u` show the end of a search begun at `since`: the
/// planner ended after it, or the collector failed after it.
fn search_ended(u: &units::Units, since: i64) -> bool {
    fn after(x: &Option<units::UnitLast>, since: i64) -> Option<&units::UnitLast> {
        x.as_ref()
            .filter(|x| !x.running())
            .filter(|x| x.exited.is_some_and(|e| e >= since))
    }
    after(&u.plan, since).is_some()
        || after(&u.collect, since).is_some_and(|c| c.result != units::SUCCESS)
}

/// Whether a procedure in `s` is applied or rolled back now, or stopped
/// on its way.
fn active(s: State) -> bool {
    matches!(
        s,
        State::Approved
            | State::Running
            | State::Verifying
            | State::RollingBack
            | State::AwaitingReboot
            | State::NeedsAttention
    )
}

/// The ends of the two ways of a procedure, shown when this screen saw
/// the procedure on its way.
fn end(s: State) -> bool {
    matches!(s, State::Done | State::RolledBack)
}

/// The executor's warnings labelled `STOP` on the screen: a procedure
/// waits for a person after its rollback, or the executor starts no new
/// procedure until a person acts (each as the executor's answer
/// documents the code). Every other warning is `WARN`.
pub const STOP_WARNINGS: &[&str] = &[
    pezate_ipc::warning::STATE_FROM_NEWER_VERSION,
    pezate_ipc::warning::STATE_INSIDE_SNAPSHOT,
    pezate_ipc::warning::STATE_LOCATION_UNKNOWN,
    pezate_ipc::warning::POLKIT_RULES_NOT_APPLIED,
    pezate_ipc::warning::POLKIT_RULES_OUTDATED,
    pezate_ipc::warning::RUNNER_HOST_ID_MISSING,
    pezate_ipc::warning::RUNNER_HOST_ID_UNTRUSTED,
    pezate_ipc::warning::SNAPSHOT_NOT_PERMITTED,
    pezate_ipc::warning::BTRFS_NOT_FOUND,
    pezate_ipc::warning::ROLLBACK_OUTCOME_UNKNOWN,
    pezate_ipc::warning::DIFF_MANUAL_RESTORE_NEEDED,
    pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING,
    pezate_ipc::warning::CONSECUTIVE_AUTO_ROLLBACKS,
];

/// The planner's warnings that this version always gives (the planner's
/// part of `pezate status`): named in the Flow pane's [`NOTES`] line
/// with no label, in this order, instead of a `WARN`.
pub const NOTE_WARNINGS: &[(&str, &str)] = &[
    (planner::NETWORK_NOT_NARROWED, NOTE_NOT_NARROWED),
    (planner::SENDING, NOTE_SENDING),
];

/// The label of one of the executor's warnings.
fn server_label(code: &str) -> Label {
    if STOP_WARNINGS.contains(&code) {
        Label::Stop
    } else {
        Label::Warn
    }
}

/// A time in the Flow pane: `HH:MMZ` on the day (UTC) of `now`,
/// `MM-DD HH:MMZ` on another day or when `now` is not known.
fn short_time(t: i64, now: Option<i64>) -> String {
    let f = pezate_ipc::utc::format(t);
    let today = now.is_some_and(|n| n.div_euclid(86_400) == t.div_euclid(86_400));
    match (f.get(5..10), f.get(11..16)) {
        (Some(_), Some(hm)) if today => format!("{hm}Z"),
        (Some(day), Some(hm)) => format!("{day} {hm}Z"),
        _ => ident(&f),
    }
}

/// A unit's last run in the Flow pane, from the words of `pezate
/// status`'s `Last fetch:` and `Last scan:` lines with [`short_time`],
/// each result in words ([`words::VALUE_WORDS`]): `-` when it never ran,
/// `STOP` when its result is not `success` (also when it never ran:
/// systemd refused its start), `WARN` when the fetcher waits to retry a
/// source that failed (`backing_off`, with the words of the failure and
/// its code on the rows after it), `OK` otherwise.
fn unit_value(
    u: Option<&units::UnitLast>,
    idle: Option<&units::FetchIdle>,
    now: Option<i64>,
    lang: Lang,
) -> (Label, String, Vec<String>) {
    let Some(u) = u else {
        return (
            Label::None,
            t(lang, h::UNIT_UNKNOWN).to_string(),
            Vec::new(),
        );
    };
    if u.running() {
        let since = u
            .started
            .map_or_else(|| "-".to_string(), |t| short_time(t, now));
        return (
            Label::Ok,
            format!("{} {since}", t(lang, h::UNIT_RUNNING_SINCE)),
            Vec::new(),
        );
    }
    let word = |code: &str| words::value(lang, code).map_or_else(|| ident(code), str::to_string);
    let result = ident(u.result);
    let ok = u.result == units::SUCCESS;
    let Some(exited) = u.exited else {
        return if ok {
            (
                Label::None,
                t(lang, h::UNIT_NEVER_RAN).to_string(),
                Vec::new(),
            )
        } else {
            (
                Label::Stop,
                format!(
                    "{}; {}: {result}",
                    t(lang, h::UNIT_NEVER_RAN),
                    t(lang, h::UNIT_NOW)
                ),
                Vec::new(),
            )
        };
    };
    let at = short_time(exited, now);
    let mut more = Vec::new();
    let text = match (idle, ok) {
        (Some(units::FetchIdle::NothingDue), _) => format!("{at} {}", word(h::UNIT_NOTHING_DUE)),
        (Some(units::FetchIdle::BackingOff(code)), _) => {
            if let Some(code) = code {
                if let Some(w) = words::value(lang, code) {
                    more.push(format!("{VALUE_PAD}{w}"));
                }
                more.push(format!("{VALUE_PAD}({})", ident(code)));
            }
            format!("{at} {}", word(h::UNIT_BACKING_OFF))
        }
        (None, true) => format!("{at} {}", word(units::SUCCESS)),
        (None, false) if u.result == units::START_LIMIT_HIT => {
            format!("{at}; {}: {result}", t(lang, h::UNIT_NOW))
        }
        (None, false) => format!("{at} {} ({result})", t(lang, h::UNIT_FAILED)),
    };
    let label = match (ok, idle) {
        (false, _) => Label::Stop,
        (true, Some(units::FetchIdle::BackingOff(_))) => Label::Warn,
        (true, _) => Label::Ok,
    };
    (label, text, more)
}

/// The indent of the rows under a part's line in the Flow pane, and
/// of a warning's code under its words: after `  WARN `.
const VALUE_PAD: &str = "       ";

/// The rows of one warning: its label and its words, then its code in
/// brackets under them (with `x<count>` when it is given `count` times,
/// once for each source), each after `indent`; a code without words is
/// shown alone, as it is.
fn warning_rows(lang: Lang, label: Label, code: &str, count: usize, indent: &str) -> Vec<Text> {
    let times = if count > 1 {
        format!(" x{count}")
    } else {
        String::new()
    };
    match words::warning(lang, code) {
        Some(w) => vec![
            Text::own(&format!("{indent}  {} {w}", label.text())),
            Text::own(&format!("{indent}{VALUE_PAD}({}){times}", ident(code))),
        ],
        None => vec![Text::own(&format!(
            "{indent}  {} {}{times}",
            label.text(),
            ident(code)
        ))],
    }
}

/// `codes` once each, in the order they come, with how many times each
/// does; `fetch_resolve_failing` (the cause, when it is known) first.
fn counted<'a>(codes: impl Iterator<Item = &'a str>) -> Vec<(&'a str, usize)> {
    let mut out: Vec<(&str, usize)> = Vec::new();
    for c in codes {
        match out.iter_mut().find(|(x, _)| *x == c) {
            Some((_, n)) => *n += 1,
            None => out.push((c, 1)),
        }
    }
    out.sort_by_key(|(c, _)| *c != crate::status::collector::FETCH_RESOLVE_FAILING);
    out
}

/// The executor's warnings the dashboard shows as a note, not a `WARN`:
/// it only says how files are opened, and a person has nothing to do
/// (`pezate status` and its JSON keep it as a warning).
pub const NOTE_SERVER_WARNINGS: &[&str] = &[pezate_ipc::warning::OPENAT2_FALLBACK];

impl Default for Model {
    fn default() -> Model {
        Model::new()
    }
}

impl Model {
    /// Nothing read yet.
    pub fn new() -> Model {
        Model {
            good: None,
            good_at: None,
            failure: None,
            local: Local::default(),
            events: VecDeque::new(),
            seen_active: BTreeSet::new(),
            names: BTreeMap::new(),
            lang: Lang::En,
            search: None,
            result: None,
            watch: None,
        }
    }

    /// Show the panes' texts, and make the events from now on, in
    /// `lang`.
    pub fn set_lang(&mut self, lang: Lang) {
        self.lang = lang;
    }

    /// `english`, a text of [`KEYED`], in the language of the panes.
    fn t(&self, english: &'static str) -> &'static str {
        t(self.lang, english)
    }

    /// Take a new read: the changes since the last good read become
    /// events. A failed read keeps the last good values.
    pub fn update<S: Source>(&mut self, snap: Snapshot, src: &S) {
        let now = snap.local.now;
        self.local = snap.local;
        match snap.exec {
            Ok((s, plans)) => {
                for uid in [s.paused_by_uid]
                    .into_iter()
                    .flatten()
                    .chain(s.plans.iter().filter_map(|p| p.rejected_by_uid))
                {
                    self.names.entry(uid).or_insert_with(|| src.name_of(uid));
                }
                if self.failure.take().is_some() {
                    self.push(now, None, self.t(EV_BACK).to_string());
                }
                if let Some((old_s, old_plans)) = self.good.take() {
                    self.diff(now, &old_s, &old_plans, &s, &plans);
                }
                for p in &plans {
                    if active(st::shown_state(p, now)) {
                        self.seen_active.insert(p.plan_id.clone());
                    }
                }
                self.good = Some((s, plans));
                self.good_at = now;
            }
            Err(e) => {
                if self.failure.is_none() && self.good.is_some() {
                    self.push(now, None, self.t(EV_LOST).to_string());
                }
                self.failure = Some(e);
            }
        }
        self.follow_search();
    }

    /// The plans and the hand-offs of the last good read, by id.
    fn listed_ids(&self) -> BTreeSet<String> {
        self.plans()
            .iter()
            .map(|p| p.plan_id.clone())
            .chain(self.hand_offs().iter().map(|x| x.plan_id.clone()))
            .collect()
    }

    /// Follow the search for updates with the units of the last read: it
    /// begins when one of its units is active, and ends when the planner
    /// ended after it began, the collector failed, or none of its units
    /// was active for [`SEARCH_GAP`]; then its result is kept for the top
    /// line ([`Model::top_line`]). A unit not read changes nothing.
    fn follow_search(&mut self) {
        let Some(now) = self.local.now else {
            return;
        };
        let u = self.local.units.clone();
        if u.fetch.is_none() || u.collect.is_none() || u.plan.is_none() {
            return;
        }
        let step = active_step(&u, self.first_fill());
        if let Some(step) = step {
            if let Some(s) = &mut self.search {
                s.step = step;
                s.seen_active = now;
                return;
            }
            let (watched, known) = match self.watch.take() {
                Some((_, known)) => (true, known),
                None => (false, self.listed_ids()),
            };
            self.search = Some(Search {
                since: active_since(&u).unwrap_or(now),
                known,
                step,
                seen_active: now,
                watched,
            });
            self.result = None;
            return;
        }
        // Asked for here, and already over before a read saw it run.
        let pending = self.watch.as_ref().map(|(at, _)| *at);
        if let (None, Some(at)) = (&self.search, pending) {
            if search_ended(&u, at) {
                let known = self.watch.take().map(|(_, k)| k).unwrap_or_default();
                self.search = Some(Search {
                    since: at,
                    known,
                    step: Step::Plan,
                    seen_active: now,
                    watched: true,
                });
            }
        }
        let Some(s) = &self.search else {
            return;
        };
        if search_ended(&u, s.since) || now - s.seen_active >= SEARCH_GAP {
            if let Some(s) = self.search.take() {
                self.end_search(&s, now);
            }
        }
    }

    /// The result of the search `s` that ended, seen at `now`: kept for
    /// the top line when `s` was watched, or it made a new plan, or
    /// something failed.
    fn end_search(&mut self, s: &Search, now: i64) {
        let u = &self.local.units;
        let after = |x: &Option<units::UnitLast>| {
            x.as_ref()
                .filter(|x| x.exited.is_some_and(|e| e >= s.since))
                .copied()
        };
        let (fetch, collect, plan) = (after(&u.fetch), after(&u.collect), after(&u.plan));
        let failed = |x: &Option<units::UnitLast>| x.is_some_and(|x| x.result != units::SUCCESS);
        let at = [collect, plan]
            .iter()
            .flatten()
            .filter_map(|x| x.exited)
            .max()
            .unwrap_or(now);
        let new = self.listed_ids().difference(&s.known).count();
        // The reason of the fetcher's failure, when every input fetched
        // failed with it (one fetched, or failing otherwise, is not it):
        // each source, and the crates.io index when the fetcher has a row
        // for it (it has no source entry).
        let all_failed_by = |code: &str| {
            self.local
                .collector
                .as_ref()
                .and_then(|c| c.status.as_ref())
                .is_some_and(|c| {
                    let lang = c
                        .lang_osv_index
                        .iter()
                        .filter(|l| l.fetch_failures.is_some())
                        .map(|l| l.fetch_last_failure.as_deref());
                    let mut reasons = c
                        .sources
                        .iter()
                        .map(|x| x.fetch_last_failure.as_deref())
                        .chain(lang)
                        .peekable();
                    reasons.peek().is_some() && reasons.all(|r| r == Some(code))
                })
        };
        // Its result is shown to a person (asked for here, or chosen here
        // while it went on), it ended as no unit was active for
        // SEARCH_GAP, and the planner did not end after it began (systemd
        // skipped it, say). A timer's search nobody chose says nothing.
        let not_run = s.watched && plan.is_none();
        let warned = self
            .local
            .collector
            .as_ref()
            .is_some_and(|c| !c.warnings.is_empty())
            || self
                .local
                .planner
                .iter()
                .any(|w| !NOTE_WARNINGS.iter().any(|(c, _)| *c == w.code));
        use words::*;
        let (text, failure) = if failed(&collect) {
            (TOP_END_COLLECT_FAILED, true)
        } else if failed(&plan) {
            (TOP_END_PLAN_FAILED, true)
        } else if new > 0 {
            (TOP_END_NEW, false)
        } else if matches!(u.fetch_idle, Some(units::FetchIdle::BackingOff(_))) {
            (TOP_END_BACKING_OFF, true)
        } else if not_run && !failed(&fetch) {
            (TOP_END_PLAN_NOT_RUN, true)
        } else if matches!(u.fetch_idle, Some(units::FetchIdle::NothingDue)) {
            (TOP_END_RECENT, false)
        } else if failed(&fetch) {
            let text = if all_failed_by(pezate_plan_model::collect_status::FETCH_RESOLVE_FAILED) {
                TOP_END_RESOLVE
            } else if all_failed_by("fetch_connect_failed") {
                TOP_END_CONNECT
            } else {
                TOP_END_FETCH_FAILED
            };
            (text, true)
        } else if warned {
            (TOP_END_NONE_WARN, false)
        } else {
            (TOP_END_NONE, false)
        };
        if s.watched || new > 0 || failure {
            let line = fill(
                words::t(self.lang, text),
                &[
                    ("time", &short_time(at, Some(now))),
                    ("n", &new.to_string()),
                ],
            );
            self.push(Some(now), None, line.clone());
            self.result = Some((line, now));
        }
    }

    /// Watch the search for updates asked for from this screen at `at`
    /// (or chosen there while one goes on): its result is shown whatever
    /// it is.
    pub fn watch_search(&mut self, at: Option<i64>) {
        if let Some(s) = &mut self.search {
            s.watched = true;
            return;
        }
        let at = at.or(self.local.now).unwrap_or(0);
        self.watch = Some((at, self.listed_ids()));
        self.result = None;
    }

    /// When the search for updates that goes on began, if one does: from
    /// the units `fresh`, read just now, when given (an active unit, or
    /// the search this screen follows when they do not show its end), else
    /// from the last read.
    pub fn search_since(&self, fresh: Option<&units::Units>) -> Option<i64> {
        let followed = self.search.as_ref().map(|s| s.since);
        let Some(u) = fresh else {
            return followed;
        };
        if active_step(u, false).is_some() {
            return active_since(u).or(followed).or(self.local.now);
        }
        followed.filter(|since| !search_ended(u, *since))
    }

    /// The line at the top of the screen, if there is one: a plan being
    /// rolled back or applied, else the search for updates that goes on
    /// and its step, else the result of the last one for
    /// [`RESULT_KEPT`] seconds.
    pub fn top_line(&self) -> Option<String> {
        let now = self.local.now;
        let states: Vec<State> = self
            .plans()
            .iter()
            .map(|p| st::shown_state(p, now))
            .collect();
        let w = |e| words::t(self.lang, e);
        if states.contains(&State::RollingBack) {
            return Some(w(words::TOP_RUN_ROLLBACK).to_string());
        }
        // Only while its steps run: the health check after them
        // (`verifying`) is in the Apply pane alone.
        if states.contains(&State::Running) {
            return Some(w(words::TOP_RUN_APPLY).to_string());
        }
        if let Some(s) = &self.search {
            let text = match s.step {
                Step::Fetch => words::TOP_RUN_FETCH,
                Step::FirstFill => words::TOP_RUN_FIRST_FILL,
                Step::Collect => words::TOP_RUN_COLLECT,
                Step::Plan => words::TOP_RUN_PLAN,
            };
            return Some(fill(w(text), &[("time", &short_time(s.since, now))]));
        }
        let (line, at) = self.result.as_ref()?;
        (now.is_some_and(|n| n - at < RESULT_KEPT)).then(|| line.clone())
    }

    fn push(&mut self, at: Option<i64>, plan: Option<&str>, text: String) {
        self.events.push_front(Seen {
            at,
            plan: plan.map(ident),
            text,
        });
        self.events.truncate(EVENTS_KEPT);
    }

    fn diff(
        &mut self,
        now: Option<i64>,
        old_s: &ExecStatus,
        old: &[PlanStatus],
        s: &ExecStatus,
        new: &[PlanStatus],
    ) {
        let before: BTreeMap<&str, State> = old
            .iter()
            .map(|p| (p.plan_id.as_str(), st::shown_state(p, now)))
            .collect();
        let mut seen = Vec::new();
        for p in new {
            let to = st::shown_state(p, now);
            let to_name = ident(&st::state_name(to));
            match before.get(p.plan_id.as_str()) {
                None => seen.push((
                    p.plan_id.clone(),
                    fill(self.t(EV_NEW), &[("state", &to_name)]),
                )),
                Some(from) if *from != to => seen.push((
                    p.plan_id.clone(),
                    fill(
                        self.t(EV_STATE),
                        &[("from", &ident(&st::state_name(*from))), ("to", &to_name)],
                    ),
                )),
                Some(_) => {}
            }
        }
        let after: BTreeSet<&str> = new.iter().map(|p| p.plan_id.as_str()).collect();
        for id in before.keys().filter(|id| !after.contains(*id)) {
            seen.push((id.to_string(), self.t(EV_GONE).to_string()));
        }
        for (id, text) in seen {
            self.push(now, Some(&id), text);
        }
        let was: BTreeSet<&String> = old_s.warnings.iter().collect();
        let is: BTreeSet<&String> = s.warnings.iter().collect();
        for w in is.difference(&was) {
            let text = fill(self.t(EV_WARN_ON), &[("code", &ident(w))]);
            self.push(now, None, text);
        }
        for w in was.difference(&is) {
            let text = fill(self.t(EV_WARN_OFF), &[("code", &ident(w))]);
            self.push(now, None, text);
        }
    }

    /// The events seen, the newest first.
    pub fn events(&self) -> impl Iterator<Item = &Seen> {
        self.events.iter()
    }

    /// The procedures waiting for approval, as shown at the last read:
    /// `pending` and `awaiting_second`, not past their expiry.
    pub fn waiting(&self) -> Vec<&PlanStatus> {
        let now = self.local.now;
        self.plans()
            .iter()
            .filter(|p| {
                matches!(
                    st::shown_state(p, now),
                    State::Pending | State::AwaitingSecond
                )
            })
            .collect()
    }

    /// The procedures on their way (approved to done, or rolling back),
    /// and those this screen saw on their way that have ended.
    pub fn applying(&self) -> Vec<&PlanStatus> {
        let now = self.local.now;
        self.plans()
            .iter()
            .filter(|p| {
                let s = st::shown_state(p, now);
                active(s) || (end(s) && self.seen_active.contains(&p.plan_id))
            })
            .collect()
    }

    /// The ids of the plans listed now.
    pub fn plan_ids(&self) -> Vec<String> {
        self.plans().iter().map(|l| l.plan_id.clone()).collect()
    }

    fn plans(&self) -> &[PlanStatus] {
        self.good.as_ref().map_or(&[], |(_, p)| p.as_slice())
    }

    /// The stored hand-offs of the last good read.
    fn hand_offs(&self) -> &[pezate_ipc::hand_off::HandOffStatus] {
        self.good
            .as_ref()
            .map_or(&[], |(s, _)| s.hand_offs.as_slice())
    }

    /// How many hand-offs of the last good read are `stored`.
    fn stored_hand_offs(&self) -> usize {
        self.hand_offs()
            .iter()
            .filter(|x| x.state == pezate_ipc::hand_off::HandOffState::Stored)
            .count()
    }

    fn plan(&self, id: &str) -> Option<&PlanStatus> {
        self.good.as_ref().and_then(|(s, _)| st::find(s, id).ok())
    }

    /// The lines of the Server pane: the head of `pezate status`, the
    /// number of the executor's warnings with its label, and the codes of
    /// the first three, those labelled `STOP` ([`STOP_WARNINGS`]) first,
    /// then [`DETAILS`]. After a failed read: the error, the time of the
    /// last good read and, under [`FROM_THAT_READ`], what it gave,
    /// indented.
    pub fn server_lines(&self) -> Vec<Text> {
        let mut out = Vec::new();
        let mut indent = "";
        if let Some(e) = &self.failure {
            out.push(Text::own(&format!(
                "{} {}",
                Label::Stop.text(),
                self.t(NOT_READ)
            )));
            for l in e.lines() {
                out.push(Text::own(&format!("  {l}")));
            }
            out.push(Text::own(&match self.good_at {
                Some(t) => fill(
                    self.t(LAST_GOOD),
                    &[("time", &ident(&pezate_ipc::utc::format(t)))],
                ),
                None => self.t(NEVER_GOOD).to_string(),
            }));
            if self.good.is_some() {
                out.push(Text::own(self.t(FROM_THAT_READ)));
                indent = "  ";
            }
        }
        let Some((s, _)) = &self.good else {
            if self.failure.is_none() {
                out.push(Text::own(self.t(NO_DATA)));
            }
            return out;
        };
        let names = |uid: u32| self.names.get(&uid).cloned().flatten();
        let running = format!("{}: running", h::EXECUTOR);
        for l in st::head_lines(s, &names).lines() {
            // The values (times, user names, codes, state names) are
            // copied as they are; the executor's mode `running` is said
            // in words.
            let l = if l == running {
                fill(
                    self.t(HEAD_EXECUTOR),
                    &[("mode", words::t(self.lang, words::V_RUNNING))],
                )
            } else {
                pezate_i18n::tr_line_flat(self.lang, KEYED, l)
            };
            out.push(Text::own(&format!("{indent}{l}")));
        }
        let mut codes: Vec<(Label, &String)> = s
            .warnings
            .iter()
            .filter(|w| !NOTE_SERVER_WARNINGS.contains(&w.as_str()))
            .map(|w| (server_label(w), w))
            .collect();
        // STOP first; the order of `status` otherwise.
        codes.sort_by_key(|(l, _)| *l != Label::Stop);
        let label = codes.first().map_or(Label::Ok, |(l, _)| *l);
        out.push(Text::own(&format!(
            "{indent}{} {}",
            label.text(),
            fill(self.t(WARNINGS), &[("n", &codes.len().to_string())])
        )));
        for (l, w) in codes.iter().take(3) {
            out.extend(warning_rows(self.lang, *l, w, 1, indent));
        }
        if !codes.is_empty() {
            out.push(Text::own(&format!("{indent}{}", self.t(DETAILS))));
        }
        let notes: Vec<&str> = NOTE_SERVER_WARNINGS
            .iter()
            .filter(|c| s.warnings.iter().any(|w| w == *c))
            .filter_map(|c| words::warning(self.lang, c))
            .collect();
        if !notes.is_empty() {
            out.push(Text::own(&format!(
                "{indent}{}",
                fill(self.t(NOTES), &[("names", &notes.join("; "))])
            )));
        }
        out
    }

    /// The lines of the Flow pane, one for each part (its label, its
    /// name, its last run or numbers), each followed by its warnings'
    /// codes; then when the timers next start the fetcher and the
    /// scanner, [`DETAILS`] when a code was shown, and [`NOTES`] naming
    /// the planner's warnings of [`NOTE_WARNINGS`] that are given.
    pub fn flow_lines(&self) -> Vec<Text> {
        let local = &self.local;
        let now = local.now;
        let mut out = vec![Text::own(self.t(CHAIN))];
        let mut codes = false;
        // The collector: the fetcher's last run, then the collector's
        // warnings.
        let cw = local
            .collector
            .as_ref()
            .map_or(&[][..], |c| c.warnings.as_slice());
        let (label, value, more) = unit_value(
            local.units.fetch.as_ref(),
            local.units.fetch_idle.as_ref(),
            now,
            self.lang,
        );
        let label = match label {
            Label::Stop => Label::Stop,
            _ if !cw.is_empty() => Label::Warn,
            l => l,
        };
        out.push(Text::own(&format!(
            "{} {}  {value}",
            label.text(),
            self.t(COLLECTOR)
        )));
        out.extend(more.iter().map(|m| Text::own(m)));
        for (code, n) in counted(cw.iter().map(|w| w.code)) {
            codes = true;
            out.extend(warning_rows(self.lang, Label::Warn, code, n, ""));
        }
        // The planner: the newest procedure, then its warnings but those
        // of the notes.
        let notes: Vec<&str> = NOTE_WARNINGS
            .iter()
            .filter(|(c, _)| local.planner.iter().any(|w| w.code == *c))
            .map(|(_, name)| self.t(name))
            .collect();
        let pw: Vec<&planner::Warning> = local
            .planner
            .iter()
            .filter(|w| !NOTE_WARNINGS.iter().any(|(c, _)| *c == w.code))
            .collect();
        let newest = self
            .plans()
            .iter()
            .filter_map(|p| pezate_ipc::utc::parse(p.created_at.as_deref()?))
            .max();
        let label = match (&self.good, pw.is_empty()) {
            (_, false) => Label::Warn,
            (None, true) => Label::None,
            (Some(_), true) => Label::Ok,
        };
        let newest = match (newest, &self.good) {
            (Some(t), _) => fill(self.t(NEWEST_PLAN), &[("time", &short_time(t, now))]),
            (None, Some(_)) => self.t(NO_PLAN_YET).to_string(),
            (None, None) => fill(self.t(NEWEST_PLAN), &[("time", "-")]),
        };
        out.push(Text::own(&format!(
            "{} {}  {newest}",
            label.text(),
            self.t(PLANNER)
        )));
        for (code, n) in counted(pw.iter().map(|w| w.code)) {
            codes = true;
            out.extend(warning_rows(self.lang, Label::Warn, code, n, ""));
        }
        // The collector's and the planner's units, when their last run
        // failed.
        for (unit, u) in [
            (units::COLLECT_UNIT, local.units.collect.as_ref()),
            (units::PLAN_UNIT, local.units.plan.as_ref()),
        ] {
            if let Some(u) = u.filter(|u| !u.running() && u.exited.is_some()) {
                if u.result != units::SUCCESS {
                    out.push(Text::own(&format!(
                        "  {} {unit} {} ({})",
                        Label::Stop.text(),
                        t(self.lang, h::UNIT_FAILED),
                        ident(u.result)
                    )));
                }
            }
        }
        // The executor: no numbers before a good read.
        let label = match (&self.failure, &self.good) {
            (Some(_), _) => Label::Stop,
            (None, None) => Label::None,
            (None, Some((s, _))) if s.paused => Label::Warn,
            (None, Some(_)) => Label::Ok,
        };
        let (n, m) = match &self.good {
            None => ("-".to_string(), "-".to_string()),
            Some(_) => (
                self.waiting().len().to_string(),
                self.plans()
                    .iter()
                    .filter(|p| active(st::shown_state(p, now)))
                    .count()
                    .to_string(),
            ),
        };
        let counts = fill(self.t(COUNTS), &[("n", &n), ("m", &m)]);
        out.push(Text::own(&format!(
            "{} {}  {counts}",
            label.text(),
            self.t(EXECUTOR)
        )));
        // The scanner, and when the timers start the next runs.
        let (label, value, _) = unit_value(local.units.scan.as_ref(), None, now, self.lang);
        out.push(Text::own(&format!(
            "{} {}  {value}",
            label.text(),
            self.t(SCANNER)
        )));
        let next: Vec<String> = [
            (NEXT_FETCH, local.units.next_fetch),
            (NEXT_SCAN, local.units.next_scan),
        ]
        .into_iter()
        .filter_map(|(t, at)| Some(fill(self.t(t), &[("time", &short_time(at?, now))])))
        .collect();
        if !next.is_empty() {
            out.push(Text::own(&format!("{} {}", self.t(NEXT), next.join("  "))));
        }
        if codes {
            out.push(Text::own(self.t(DETAILS)));
        }
        if !notes.is_empty() {
            out.push(Text::own(&fill(
                self.t(NOTES),
                &[("names", &notes.join("; "))],
            )));
        }
        out
    }

    /// The Waiting for approval pane for `width` columns (after the
    /// mark of the chosen procedure): the header rows, and the rows of
    /// each procedure. When every procedure fits on one row, the columns
    /// are ID, PACKAGES, EXPIRES and STATE; otherwise each procedure has
    /// two rows from the start, ID, STATE and EXPIRES under a one-row
    /// header, then its PACKAGES indented by two, so that no value is
    /// ever under the heading of another. With nothing waiting, no header
    /// and one row ([`NO_WAITING`], then [`FIRST_FILL`] while the
    /// collector's first fill runs); before any good read, [`NO_DATA`].
    pub fn waiting_rows(&self, width: usize) -> (Vec<Text>, Vec<Vec<Text>>) {
        let now = self.local.now;
        if self.good.is_none() {
            return (Vec::new(), vec![vec![Text::own(self.t(NO_DATA))]]);
        }
        let waiting = self.waiting();
        if waiting.is_empty() {
            let mut rows = Text::own(self.t(NO_WAITING)).wrap(width);
            if self.first_fill() {
                rows.extend(Text::own(self.t(FIRST_FILL)).wrap(width));
            }
            return (Vec::new(), vec![rows]);
        }
        let cells: Vec<[String; 4]> = waiting
            .iter()
            .map(|p| {
                [
                    ident(&p.plan_id),
                    p.summary.as_deref().map_or_else(|| "-".to_string(), ident),
                    p.expires_at
                        .as_deref()
                        .filter(|t| pezate_ipc::utc::parse(t).is_some())
                        .map_or_else(|| "-".to_string(), ident),
                    ident(&st::state_name(st::shown_state(p, now))),
                ]
            })
            .collect();
        let one = [H_ID, H_PACKAGES, H_EXPIRES, H_STATE].map(|h| self.t(h).to_string());
        let one_rows: Vec<Vec<String>> = cells.iter().map(|c| c.to_vec()).collect();
        let (header, lines) = columns(&one, &one_rows);
        if lines
            .iter()
            .chain([&header])
            .all(|l| pezate_i18n::width(l) <= width)
        {
            return (
                vec![Text::own(&header)],
                lines.iter().map(|l| vec![Text::own(l)]).collect(),
            );
        }
        let two = [H_ID, H_STATE, H_EXPIRES].map(|h| self.t(h).to_string());
        let two_rows: Vec<Vec<String>> = cells
            .iter()
            .map(|[id, _, expires, state]| vec![id.clone(), state.clone(), expires.clone()])
            .collect();
        let (header, lines) = columns(&two, &two_rows);
        let plans = lines
            .iter()
            .zip(&cells)
            .map(|(l, c)| {
                let mut rows = Text::own(l).wrap(width);
                for r in Text::own(&c[1]).wrap(width.saturating_sub(2)) {
                    rows.push(Text::own(&format!("  {}", r.as_str())));
                }
                rows
            })
            .collect();
        (Text::own(&header).wrap(width), plans)
    }

    /// Whether the collector's first fill runs ([`crate::status::collector::first_fill`],
    /// or the line `pezate status` prints before the collector's first
    /// status file).
    fn first_fill(&self) -> bool {
        self.local.collector.as_ref().is_some_and(|c| {
            !crate::status::collector::first_fill(c).is_empty()
                || crate::status::collector::first_fill_started_line(
                    c,
                    self.local.units.fetch.as_ref(),
                )
                .is_some()
        })
    }

    /// One line per procedure on its way: its label, its id, the states
    /// of its way with the one it is in between brackets, and a bar of
    /// where it is (not of how much is done: the executor does not
    /// tell).
    pub fn apply_lines(&self) -> Vec<Text> {
        const FORWARD: [State; 4] = [
            State::Approved,
            State::Running,
            State::Verifying,
            State::Done,
        ];
        const BACK: [State; 3] = [State::RollingBack, State::AwaitingReboot, State::RolledBack];
        const BAR: usize = 12;
        let now = self.local.now;
        if self.good.is_none() {
            return vec![Text::own(self.t(NO_DATA))];
        }
        let applying = self.applying();
        if applying.is_empty() {
            return vec![Text::own(self.t(NO_APPLYING))];
        }
        applying
            .iter()
            .map(|p| {
                let s = st::shown_state(p, now);
                let (label, way): (Label, &[State]) = if FORWARD.contains(&s) {
                    (Label::Ok, &FORWARD)
                } else if BACK.contains(&s) {
                    (Label::Warn, &BACK)
                } else {
                    (Label::Stop, &[State::NeedsAttention])
                };
                let at = way.iter().position(|w| *w == s).unwrap_or(0);
                let names: Vec<String> = way
                    .iter()
                    .map(|w| {
                        let n = st::state_name(*w);
                        if *w == s {
                            format!("[{n}]")
                        } else {
                            n
                        }
                    })
                    .collect();
                let filled = (at + 1) * BAR / way.len();
                Text::own(&format!(
                    "{} {}  {}  {}{}",
                    label.text(),
                    ident(&p.plan_id),
                    names.join(" > "),
                    "#".repeat(filled),
                    "-".repeat(BAR - filled)
                ))
            })
            .collect()
    }

    /// One line per event, the newest first: the time (UTC), the
    /// procedure and what changed.
    pub fn event_lines(&self) -> Vec<Text> {
        if self.events.is_empty() {
            return vec![Text::own(self.t(NO_EVENTS))];
        }
        self.events
            .iter()
            .map(|e| {
                let at = e.at.map_or_else(|| "-".to_string(), clock);
                match &e.plan {
                    Some(p) => Text::own(&format!("{at}  {p}  {}", e.text)),
                    None => Text::own(&format!("{at}  {}", e.text)),
                }
            })
            .collect()
    }

    /// The error of the last read, if it failed.
    pub fn failure(&self) -> Option<&str> {
        self.failure.as_deref()
    }

    /// The warnings now, each with its label, code and how many times it
    /// is given: the executor's (but [`NOTE_SERVER_WARNINGS`]), `STOP`
    /// first, then the collector's, the planner's (but
    /// [`NOTE_WARNINGS`]) and the notifier's `notifier`, each `WARN`.
    fn warnings_now<'a>(
        &'a self,
        notifier: &'a [st::notifier::Warning],
    ) -> Vec<(Label, &'a str, usize)> {
        let mut out: Vec<(Label, &str, usize)> = Vec::new();
        if let (Some((s, _)), None) = (&self.good, &self.failure) {
            let mut codes: Vec<(Label, &str, usize)> = s
                .warnings
                .iter()
                .filter(|w| !NOTE_SERVER_WARNINGS.contains(&w.as_str()))
                .map(|w| (server_label(w), w.as_str(), 1))
                .collect();
            codes.sort_by_key(|(l, _, _)| *l != Label::Stop);
            out.extend(codes);
        }
        let cw = self
            .local
            .collector
            .as_ref()
            .map_or(&[][..], |c| c.warnings.as_slice());
        let rest = counted(
            cw.iter()
                .map(|w| w.code)
                .chain(
                    self.local
                        .planner
                        .iter()
                        .filter(|w| !NOTE_WARNINGS.iter().any(|(c, _)| *c == w.code))
                        .map(|w| w.code),
                )
                .chain(notifier.iter().map(|w| w.code)),
        );
        out.extend(rest.into_iter().map(|(c, n)| (Label::Warn, c, n)));
        out
    }

    /// The Details page, from the last read and `more`: its first line
    /// (when it was read, and that `r` reads again), then the warnings
    /// now in the display language, each with its code, and the text of
    /// `pezate status` as that command prints it.
    pub fn details_lines(&self, more: &StatusMore) -> (String, Vec<String>) {
        let lang = self.lang;
        let w = |e| words::t(lang, e);
        let now = self.local.now;
        let at = now.map_or_else(|| "-".to_string(), |t| short_time(t, now));
        let first = fill(w(words::DETAILS_READ_AT), &[("time", &at)]);
        let warnings = self.warnings_now(&more.notifier);
        let mut out = vec![fill(
            w(words::DETAILS_WARNINGS),
            &[("n", &warnings.len().to_string())],
        )];
        if warnings.is_empty() {
            out.push(w(words::DETAILS_NONE).to_string());
        }
        for (label, code, n) in &warnings {
            let times = if *n > 1 {
                format!(" x{n}")
            } else {
                String::new()
            };
            out.push(match words::warning(lang, code) {
                Some(words) => format!("  {} {words} ({}){times}", label.text(), ident(code)),
                None => format!("  {} {}{times}", label.text(), ident(code)),
            });
        }
        out.push(String::new());
        out.push(w(words::DETAILS_BELOW).to_string());
        let exec = match &self.failure {
            Some(_) => None,
            None => self.good.as_ref().map(|(s, _)| s),
        };
        let busy = self.failure.as_deref().is_some_and(|e| {
            e.starts_with(&format!(
                "executor refused: {} (",
                pezate_ipc::EXECUTOR_BUSY
            ))
        });
        let collector = self.local.collector.clone().unwrap_or(Collector {
            status: None,
            warnings: Vec::new(),
            now,
        });
        let integrity = more
            .integrity
            .clone()
            .unwrap_or(crate::integrity::Integrity {
                status: None,
                problem: None,
                reason: None,
                now,
            });
        let text = st::human_status_with(
            exec,
            busy,
            &collector,
            more.service.as_ref(),
            &self.local.units,
            &self.local.planner,
            &more.notifier,
            &integrity,
        );
        out.extend(text.lines().map(str::to_string));
        (first, out)
    }

    /// What opening `id` shows: [`PACKAGES`] with the SUMMARY of the
    /// list, the text of `pezate status <plan_id>`, then, for a plan that
    /// waits for an approval, how to go on: with `approvals` (the screen
    /// offers them), the keys or the Menu entry to use ([`OPEN_KEYS`],
    /// [`OPEN_MENU`]); without, the lines to type.
    fn open_lines(&self, id: &str, approvals: bool) -> Vec<Text> {
        let Some(p) = self.plan(id) else {
            return vec![Text::own(self.t(OPEN_GONE))];
        };
        let summary = self
            .plans()
            .iter()
            .find(|l| l.plan_id == p.plan_id)
            .and_then(|l| l.summary.as_deref())
            .map_or_else(|| "-".to_string(), ident);
        let mut out = vec![Text::own(&fill(self.t(PACKAGES), &[("summary", &summary)]))];
        out.extend(st::human_one_at(p, self.local.now).lines().map(Text::own));
        let id = ident(&p.plan_id);
        match st::shown_state(p, self.local.now) {
            State::Pending if approvals => {
                out.push(Text::own(""));
                out.push(Text::own(self.t(OPEN_KEYS)));
                return out;
            }
            State::AwaitingSecond if approvals => {
                out.push(Text::own(""));
                out.push(Text::own(self.t(OPEN_MENU)));
                return out;
            }
            State::Pending => {
                out.push(Text::own(""));
                out.push(Text::own(self.t(OPEN_APPROVE)));
                out.push(Text::own(&format!("    pezate approve {id}")));
            }
            State::AwaitingSecond => {
                out.push(Text::own(""));
                out.push(Text::own(self.t(OPEN_SECOND)));
                out.push(Text::own(&format!("    pezate approve --dangerous {id}")));
            }
            _ => return out,
        }
        out.push(Text::own(self.t(OPEN_REJECT)));
        out.push(Text::own(&format!(
            "    pezate reject {id} --reason <text>"
        )));
        out
    }
}

/// The header and the rows of a table, each cell padded to its
/// column's width with two spaces between columns (none after the last).
fn columns(header: &[String], rows: &[Vec<String>]) -> (String, Vec<String>) {
    let mut widths: Vec<usize> = header.iter().map(|h| pezate_i18n::width(h)).collect();
    for r in rows {
        for (w, c) in widths.iter_mut().zip(r) {
            *w = (*w).max(pezate_i18n::width(c));
        }
    }
    let line = |cells: &[String]| {
        let mut s = String::new();
        for (i, (c, w)) in cells.iter().zip(&widths).enumerate() {
            s.push_str(c);
            if i + 1 < cells.len() {
                s.push_str(&" ".repeat(w.saturating_sub(pezate_i18n::width(c)) + 2));
            }
        }
        s
    };
    (line(header), rows.iter().map(|r| line(r)).collect())
}

/// `HH:MM:SSZ` of a time.
fn clock(t: i64) -> String {
    let f = pezate_ipc::utc::format(t);
    f.get(11..).map_or(f.clone(), str::to_string)
}

/// `YYYY-MM-DD HH:MM:SSZ` of a time, in UTC: the time of
/// [`pezate_ipc::utc::format`] with a space for its `T`. UTC as the
/// other panes, `pezate status` and the audit log give it.
fn stamp(t: i64) -> String {
    pezate_ipc::utc::format(t).replacen('T', " ", 1)
}

/// The line form after what `pezate status` printed: the procedures as
/// `pezate list` prints them, then those waiting for approval, each with
/// the line to type.
pub fn line_form(plans: &[PlanStatus], now: Option<i64>) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    let _ = writeln!(o, "\n== {} ==", L_PLANS);
    o.push_str(&crate::list::human_default_at(plans, now));
    let _ = writeln!(o, "\n== {} ==", L_WAITING);
    let waiting: Vec<&PlanStatus> = plans
        .iter()
        .filter(|p| {
            matches!(
                st::shown_state(p, now),
                State::Pending | State::AwaitingSecond
            )
        })
        .collect();
    if waiting.is_empty() {
        let _ = writeln!(o, "{}", NO_WAITING);
        return o;
    }
    let _ = writeln!(o, "{}", L_TYPE);
    for p in waiting {
        let id = ident(&p.plan_id);
        let summary = p.summary.as_deref().map_or_else(|| "-".to_string(), ident);
        let state = st::shown_state(p, now);
        let _ = writeln!(o, "  {id}  {summary}  {}", ident(&st::state_name(state)));
        if state == State::AwaitingSecond {
            let _ = writeln!(o, "    pezate approve --dangerous {id}");
        } else {
            let _ = writeln!(o, "    pezate approve {id}");
        }
    }
    o
}

/// The panes, in the order Tab goes through them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    /// Server.
    Server = 0,
    /// Flow.
    Flow = 1,
    /// Waiting for approval.
    Waiting = 2,
    /// Apply and rollback.
    Apply = 3,
    /// Recent events.
    Events = 4,
}

const PANES: [Pane; 5] = [
    Pane::Server,
    Pane::Flow,
    Pane::Waiting,
    Pane::Apply,
    Pane::Events,
];

#[derive(Debug, Clone)]
enum Screen {
    Main,
    Open {
        id: String,
        state: Option<State>,
        /// Its plan_hash when it was opened.
        hash: Option<String>,
        lines: Vec<Text>,
        banner: Option<String>,
        top: usize,
    },
    Help {
        top: usize,
    },
    /// Lines that say why nothing was sent for the procedure `id`.
    Notice {
        id: String,
        lines: Vec<Text>,
        top: usize,
    },
    /// The Menu.
    Menu(menu::Menu),
    /// A page the Menu opened.
    View(View),
    /// The display language asked ([`App::ask_language`]); `at` is the
    /// choice the cursor is on, in [`LANGUAGE_CHOICES`].
    Language {
        at: usize,
    },
}

/// What a page of the Menu shows.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ViewKind {
    /// Lines to read (the text of a command).
    Text,
    /// All plans, of every state but those `pezate list` only counts,
    /// or of the one state chosen; made again at each read.
    AllPlans(Option<State>),
    /// Lines naming plans, each to be opened.
    Pick,
    /// The stored hand-offs, each to be chosen for the Menu; made again
    /// at each read.
    HandOffs,
    /// What `pezate status` prints, with the warnings first; made again
    /// only when `r` is pressed on it, never by the reads of the panes.
    Details,
    /// Lines that say why nothing was done; Enter or `q` goes back to
    /// the panes.
    Said,
}

/// A page the Menu opened: its title, the lines that stay at its top,
/// the lines under them, and for each of those the plan it names.
#[derive(Debug, Clone)]
struct View {
    kind: ViewKind,
    title: String,
    pinned: Vec<Text>,
    lines: Vec<Text>,
    picks: Vec<Option<String>>,
    /// The plan chosen, by its id.
    chosen: Option<String>,
    top: usize,
}

impl View {
    fn text(title: &str, lines: &[String], pinned: usize) -> View {
        let pinned = pinned.min(lines.len());
        View {
            kind: ViewKind::Text,
            title: title.to_string(),
            pinned: lines[..pinned].iter().map(|l| Text::own(l)).collect(),
            lines: lines[pinned..].iter().map(|l| Text::own(l)).collect(),
            picks: Vec::new(),
            chosen: None,
            top: 0,
        }
    }

    /// The line of the plan chosen, if any.
    fn at(&self) -> Option<usize> {
        let id = self.chosen.as_ref()?;
        self.picks.iter().position(|p| p.as_ref() == Some(id))
    }

    /// Choose the first plan when none is chosen (or the one chosen is
    /// no longer listed).
    fn settle(&mut self) {
        if self.at().is_none() {
            self.chosen = self.picks.iter().flatten().next().cloned();
        }
    }

    /// Move the choice by `k` among the lines that name a plan.
    fn step(&mut self, k: Key, h: usize) {
        let ids: Vec<(usize, &String)> = self
            .picks
            .iter()
            .enumerate()
            .filter_map(|(i, p)| p.as_ref().map(|id| (i, id)))
            .collect();
        let Some(last) = ids.len().checked_sub(1) else {
            return;
        };
        let now = self
            .at()
            .and_then(|a| ids.iter().position(|(i, _)| *i == a))
            .unwrap_or(0);
        let to = match k {
            Key::Up | Key::Char('k') => now.saturating_sub(1),
            Key::Down | Key::Char('j') => (now + 1).min(last),
            Key::PageUp => now.saturating_sub(h.max(1)),
            Key::PageDown | Key::Char(' ') => (now + h.max(1)).min(last),
            Key::Home | Key::Char('g') => 0,
            Key::End | Key::Char('G') => last,
            _ => now,
        };
        self.chosen = Some(ids[to].1.clone());
    }
}

/// What a key asks of the loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Nothing more than drawing again.
    None,
    /// End.
    Quit,
    /// Read again now.
    Refresh,
    /// Read again, then open this procedure.
    Open(String),
    /// Read this procedure in full to approve it ([`approve::approve`]).
    ReadApprove(String),
    /// Reject this procedure, opened under this plan_hash
    /// ([`approve::reject`]).
    Reject(String, String),
    /// Reject this stored hand-off ([`approve::reject_hand_off`]).
    RejectHandOff(String),
    /// Roll this procedure back, read to the end and signed
    /// ([`signed::rollback`]).
    Rollback(String),
    /// Keep this procedure as it is, read to the end and signed
    /// ([`signed::keep`]).
    Keep(String),
    /// The second approval of this procedure, read to the end, each
    /// marked step confirmed and signed ([`second::second`]).
    Second(String),
    /// Pause, after a yes ([`menu::pause`]).
    Pause,
    /// Resume, after a yes ([`menu::resume`]).
    Resume,
    /// Start the fetcher and the scanner now ([`menu::Commands::check`]).
    Check,
    /// Show what `pezate integrity` shows.
    Integrity,
    /// Check the audit log, as `pezate audit` does.
    Audit,
    /// Show the planner's record of this procedure.
    Planner(String),
    /// Open the Details page, from the last read.
    Details,
    /// Read again now, then make the Details page again.
    ReadDetails,
    /// Write this stored hand-off out as files
    /// ([`write_out::write_out`]).
    WriteOut(String),
    /// This display language was chosen on the screen: save it and show
    /// the screens in it ([`Start::save_language`]).
    Language(Lang),
}

/// The state of the screen: the model, the pane in use, the place in
/// each pane and what is open.
#[derive(Debug, Clone)]
pub struct App {
    /// What was read.
    pub model: Model,
    screen: Screen,
    focus: Pane,
    tops: [usize; 5],
    selected: usize,
    chosen: Option<String>,
    heights: [usize; 5],
    open_height: usize,
    approvals: bool,
    apply_selected: usize,
    apply_chosen: Option<String>,
    lang: Lang,
    /// The plans a rollback was signed for on this screen whose answer
    /// was not seen.
    rolled_here: Vec<String>,
    /// The plans whose rollback signed on this screen ended in
    /// `needs_attention`.
    stopped_here: Vec<String>,
    /// The pane in use is drawn in cyan, its title in bold
    /// ([`App::set_colour`]).
    colour: bool,
    /// The marks of the screen drawn last ([`App::marks`]).
    marks: Vec<Mark>,
}

/// A row of a pane's content: `text` padded to `width` columns.
fn padded(text: &Text, width: usize) -> String {
    format!(
        "{}{}",
        text.as_str(),
        " ".repeat(width.saturating_sub(text.cols()))
    )
}

/// A border section of `len` columns: `- <title> ---`, or dashes when
/// the title does not fit.
fn border_part(title: &str, len: usize) -> String {
    let w = pezate_i18n::width(title);
    if title.is_empty() || w + 3 > len {
        return "-".repeat(len);
    }
    format!("- {title} {}", "-".repeat(len - w - 3))
}

/// `rows` wrapped to `width`.
fn wrapped(rows: &[Text], width: usize) -> Vec<Text> {
    rows.iter().flat_map(|r| r.wrap(width)).collect()
}

/// The window of `rows` from `top`, `h` rows, padded with empty rows.
fn window(rows: &[Text], top: usize, h: usize) -> Vec<Text> {
    let mut out: Vec<Text> = rows.iter().skip(top).take(h).cloned().collect();
    while out.len() < h {
        out.push(Text::own(""));
    }
    out
}

/// The byte in a border section where `border_part(title, len)` puts
/// the title: after `- `. `None` when the title does not fit.
fn title_at(title: &str, len: usize) -> Option<usize> {
    (!title.is_empty() && pezate_i18n::width(title) + 3 <= len).then_some(2)
}

/// The marks of the top line of the pane in use, for its section
/// `from..to` (in bytes, from its left corner to its right one) drawn
/// by `border_part(title, len)` after the corner: the line in cyan and
/// the title in bold.
fn top_marks(
    marks: &mut Vec<Mark>,
    row: usize,
    (from, to): (usize, usize),
    title: &str,
    len: usize,
) {
    let accent = |start: usize, end: usize| Mark {
        row,
        start,
        end,
        look: Look::Accent,
    };
    match title_at(title, len) {
        Some(at) => {
            let t0 = from + 1 + at;
            let t1 = t0 + title.len();
            marks.push(accent(from, t0));
            marks.push(Mark {
                row,
                start: t0,
                end: t1,
                look: Look::Strong,
            });
            if t1 < to {
                marks.push(accent(t1, to));
            }
        }
        None => marks.push(accent(from, to)),
    }
}

/// The marks of the side lines of a row of the pane in use: the bytes
/// `at` of `rows[row]`, each only when it is a `|` there.
fn line_marks(marks: &mut Vec<Mark>, rows: &[Text], row: usize, at: &[usize]) {
    let Some(text) = rows.get(row) else {
        return;
    };
    for &a in at {
        if text.as_str().as_bytes().get(a) == Some(&b'|') {
            marks.push(Mark {
                row,
                start: a,
                end: a + 1,
                look: Look::Accent,
            });
        }
    }
}

/// The marks of a pane as wide as the screen whose top line is
/// `rows[first]` (drawn with `title` in a section of `len`) and whose
/// rows follow it to the end of `rows`.
fn pane_marks(marks: &mut Vec<Mark>, rows: &[Text], first: usize, title: &str, len: usize) {
    let Some(top) = rows.get(first) else {
        return;
    };
    top_marks(marks, first, (0, top.as_str().len()), title, len);
    for row in first + 1..rows.len() {
        let end = rows[row].as_str().len().saturating_sub(1);
        line_marks(marks, rows, row, &[0, end]);
    }
}

impl App {
    /// A screen showing `model`.
    pub fn new(model: Model) -> App {
        App {
            model,
            screen: Screen::Main,
            focus: Pane::Waiting,
            tops: [0; 5],
            selected: 0,
            chosen: None,
            heights: [1; 5],
            open_height: 1,
            approvals: false,
            apply_selected: 0,
            apply_chosen: None,
            lang: Lang::En,
            rolled_here: Vec::new(),
            stopped_here: Vec::new(),
            colour: false,
            marks: Vec::new(),
        }
    }

    /// Show the texts of the Menu and of its pages in `lang`.
    pub fn set_lang(&mut self, lang: Lang) {
        self.lang = lang;
        self.model.set_lang(lang);
    }

    /// Draw the pane in use in colour: its top line (title included)
    /// and its side lines in cyan, its title in bold; `>` stays. Only
    /// the main screen has marks; nothing else ever has a colour.
    pub fn set_colour(&mut self, on: bool) {
        self.colour = on;
    }

    /// The marks of the screen [`App::render`] drew last
    /// ([`pezate_term::frame_marked`]); none without colour.
    pub fn marks(&self) -> &[Mark] {
        &self.marks
    }

    /// Ask for the display language first ([`LANGUAGE_CHOICES`]): the
    /// choice is on `now`, the language the screens are shown in, and
    /// only Enter on one chooses it ([`Action::Language`]); Esc, `q` and
    /// Backspace go to the panes without a choice. `false`, and nothing
    /// asked, when `now` is not offered ([`language_offered`]).
    pub fn ask_language(&mut self, now: Lang) -> bool {
        let Some(at) = language_offered(now) else {
            return false;
        };
        self.screen = Screen::Language { at };
        true
    }

    /// The procedure chosen in the Apply and rollback pane.
    pub fn apply_selected(&self) -> Option<String> {
        self.model
            .applying()
            .get(self.apply_selected)
            .map(|p| p.plan_id.clone())
    }

    /// Whether the Menu is open.
    pub fn menu_open(&self) -> bool {
        matches!(self.screen, Screen::Menu(_))
    }

    /// The plan `id` as the Menu is about it, from the last read.
    fn chosen_of(&self, id: &str) -> Option<menu::Chosen> {
        let Some(p) = self.model.plans().iter().find(|p| p.plan_id == id) else {
            return self.hand_off_of(id);
        };
        let warnings = self
            .model
            .good
            .as_ref()
            .map_or(&[][..], |(s, _)| s.warnings.as_slice());
        Some(menu::Chosen {
            plan_id: p.plan_id.clone(),
            state: st::shown_state(p, self.model.local.now),
            plan_hash: p.plan_hash.clone(),
            keepable: signed::keepable(p, warnings),
            rolled_here: self.rolled_here.iter().any(|r| r == id),
            stopped_here: self.stopped_here.iter().any(|r| r == id),
            hand_off: None,
        })
    }

    /// The stored hand-off `id` as the Menu is about it, from the last
    /// read: what `status <plan_id>` says of it, but its first line (the
    /// Menu's own line names it) and the line on the command (the Menu
    /// has the entry).
    fn hand_off_of(&self, id: &str) -> Option<menu::Chosen> {
        let x = self
            .model
            .hand_offs()
            .iter()
            .find(|x| x.plan_id == id && pezate_plan_model::is_plan_id(id))?;
        let summary = st::human_hand_off(x)
            .lines()
            .skip(1)
            .filter(|l| *l != h::HAND_OFF_HINT)
            .map(str::to_string)
            .collect();
        Some(menu::Chosen {
            plan_id: x.plan_id.clone(),
            // Not a state of a hand-off: nothing is offered by it.
            state: State::Superseded,
            plan_hash: x.plan_hash.clone(),
            keepable: false,
            rolled_here: false,
            stopped_here: false,
            hand_off: Some(menu::HandOffShown {
                lines: summary,
                stored: x.state == pezate_ipc::hand_off::HandOffState::Stored,
            }),
        })
    }

    /// The entries of the Menu about `plan`, now.
    fn menu_items(&self, plan: Option<&menu::Chosen>) -> Vec<menu::Item> {
        let paused = self.model.good.as_ref().map(|(s, _)| s.paused);
        let hand_offs = !self.model.hand_offs().is_empty();
        menu::items_with(plan, paused, self.approvals, hand_offs)
    }

    /// Open the Menu, about the plan chosen in the pane in use. Nothing
    /// is sent.
    pub fn open_menu(&mut self) {
        let id = match self.focus {
            Pane::Waiting => self.selected(),
            Pane::Apply => self.apply_selected(),
            _ => None,
        };
        let plan = id.and_then(|id| self.chosen_of(&id));
        let items = self.menu_items(plan.as_ref());
        self.screen = Screen::Menu(menu::Menu::new(plan, items));
    }

    /// Open the Menu about the stored hand-off `id`. Nothing is sent.
    fn open_menu_for(&mut self, id: &str) {
        let plan = self.chosen_of(id);
        let items = self.menu_items(plan.as_ref());
        self.screen = Screen::Menu(menu::Menu::new(plan, items));
    }

    /// Show the stored hand-offs, each to be chosen.
    fn show_hand_offs(&mut self, chosen: Option<String>) {
        let mut v = View::text(menu::t(self.lang, menu::HAND_OFFS), &[], 0);
        v.kind = ViewKind::HandOffs;
        v.chosen = chosen;
        self.screen = Screen::View(v);
        self.make_hand_offs();
    }

    /// Make the list of the stored hand-offs again from the last read:
    /// one line each, as `pezate status` lists them.
    fn make_hand_offs(&mut self) {
        let Screen::View(v) = &self.screen else {
            return;
        };
        if v.kind != ViewKind::HandOffs {
            return;
        }
        let rows: Vec<(String, Option<String>)> = self
            .model
            .good
            .as_ref()
            .map(|(s, _)| {
                st::hand_offs_listed(s)
                    .into_iter()
                    .map(|(x, id)| (st::hand_off_row(x), id.map(str::to_string)))
                    .collect()
            })
            .unwrap_or_default();
        if let Screen::View(v) = &mut self.screen {
            v.lines = rows.iter().map(|(l, _)| Text::own(l)).collect();
            v.picks = rows.into_iter().map(|(_, id)| id).collect();
            v.settle();
        }
    }

    /// Back to the panes.
    pub fn back_to_main(&mut self) {
        self.screen = Screen::Main;
    }

    /// Open the Details page from the last read and `more`; with
    /// `again`, when it is open, make it again with its place kept.
    pub fn show_details(&mut self, more: &StatusMore, again: bool) {
        let (first, lines) = self.model.details_lines(more);
        let title = menu::t(self.lang, menu::DETAILS);
        let mut v = View::text(title, &[first], 1);
        v.kind = ViewKind::Details;
        v.lines = lines.iter().map(|l| Text::own(l)).collect();
        if again {
            match &self.screen {
                Screen::View(old) if old.kind == ViewKind::Details => v.top = old.top,
                _ => return,
            }
        }
        self.screen = Screen::View(v);
    }

    /// Whether the Details page is open.
    pub fn details_open(&self) -> bool {
        matches!(&self.screen, Screen::View(v) if v.kind == ViewKind::Details)
    }

    /// Say that a search for updates goes on since `since`, in place of
    /// the question of `Look for updates now`: nothing is sent.
    pub fn show_already(&mut self, since: i64, now: Option<i64>) {
        let lines = menu::already_lines(since, now, self.lang);
        let mut v = View::text(menu::t(self.lang, menu::CHECK), &lines, 0);
        v.kind = ViewKind::Said;
        self.screen = Screen::View(v);
    }

    /// Show a page of lines the Menu opened, the first `pinned` of them
    /// kept at its top.
    pub fn show_text(&mut self, title: &str, lines: &[String], pinned: usize) {
        self.screen = Screen::View(View::text(title, lines, pinned));
    }

    /// Show All plans.
    fn show_all_plans(&mut self, filter: Option<State>, chosen: Option<String>) {
        let mut v = View::text("", &[], 0);
        v.kind = ViewKind::AllPlans(filter);
        v.chosen = chosen;
        self.screen = Screen::View(v);
        self.make_all_plans();
    }

    /// Make All plans again from the last read.
    fn make_all_plans(&mut self) {
        let Screen::View(v) = &self.screen else {
            return;
        };
        let ViewKind::AllPlans(filter) = v.kind else {
            return;
        };
        let (title, lines, picks) =
            menu::all_plans(self.model.plans(), filter, self.model.local.now, self.lang);
        if let Screen::View(v) = &mut self.screen {
            v.title = title;
            v.lines = lines.iter().map(|l| Text::own(l)).collect();
            v.picks = picks;
            v.settle();
        }
    }

    /// After a resume from the Menu: back to the panes, or, when the
    /// executor refused it because plans hold the host, the list of
    /// those plans, each listed one to be opened.
    pub fn after_resume(&mut self, ended: menu::Ended) {
        let menu::Ended::Blocked(parts) = ended else {
            self.screen = Screen::Main;
            return;
        };
        let ids = self.model.plan_ids();
        let mut v = View::text(
            menu::t(self.lang, menu::RESUME),
            &[menu::t(self.lang, menu::NOT_RESUMED).to_string()],
            1,
        );
        v.kind = ViewKind::Pick;
        for p in &parts {
            let first = p.split(' ').next().unwrap_or("");
            v.picks.push(
                ids.iter()
                    .find(|id| ident(id) == first && !first.is_empty())
                    .cloned(),
            );
            v.lines.push(Text::own(p));
        }
        v.settle();
        self.screen = Screen::View(v);
    }

    /// The lines before the question of a resume, from the last read.
    pub fn paused_lines(&self) -> Vec<String> {
        let Some((s, _)) = &self.model.good else {
            return Vec::new();
        };
        let who = s
            .paused_by_uid
            .and_then(|u| self.model.names.get(&u).cloned().flatten());
        menu::paused_lines(s, who.as_deref(), self.lang)
    }

    /// Offer the first approval and the rejection of an open procedure
    /// that waits for its first approval (`a` and `x`).
    pub fn allow_approvals(&mut self) {
        self.approvals = true;
    }

    /// Whether `a` and `x` work in the procedure open now: approvals
    /// are offered, and it waits for its first approval, unchanged since
    /// it was opened.
    fn can_decide(&self) -> Option<(String, String)> {
        let Screen::Open {
            id,
            state,
            banner,
            hash,
            ..
        } = &self.screen
        else {
            return None;
        };
        let hash = hash.as_ref()?;
        (self.approvals && banner.is_none() && *state == Some(State::Pending))
            .then(|| (id.clone(), hash.clone()))
    }

    /// After a rollback of `id` from this screen, how it ended: a plan
    /// whose answer was not seen is not offered a rollback again; one
    /// that ended in `needs_attention` is, under
    /// [`signed::ROLLED_HERE_STOP`]; after a refusal (nothing changed) it
    /// is offered as before.
    pub fn after_rollback(&mut self, id: &str, rolled: signed::Rolled) {
        let mark = |list: &mut Vec<String>, on: bool| {
            list.retain(|r| r != id);
            if on {
                list.push(id.to_string());
            }
        };
        match rolled {
            signed::Rolled::NotSent | signed::Rolled::Refused => {}
            signed::Rolled::NoAnswer => {
                mark(&mut self.rolled_here, true);
                mark(&mut self.stopped_here, false);
            }
            signed::Rolled::Stopped => mark(&mut self.stopped_here, true),
            signed::Rolled::Answered => mark(&mut self.stopped_here, false),
        }
    }

    /// After an approval, a rejection, a rollback or a keep from this
    /// screen: back to the panes, or the lines that say why nothing was
    /// sent.
    pub fn after_decision(&mut self, id: &str, out: approve::Outcome) {
        match out {
            approve::Outcome::Back => self.screen = Screen::Main,
            approve::Outcome::Notice(lines) => {
                self.screen = Screen::Notice {
                    id: id.to_string(),
                    lines: lines.iter().map(|l| Text::own(l)).collect(),
                    top: 0,
                }
            }
            approve::Outcome::Done { event } => {
                self.screen = Screen::Main;
                if let Some(e) = event {
                    let at = self.model.local.now;
                    self.model
                        .push(at, Some(id), event_text(self.lang, e).to_string());
                }
            }
        }
    }

    /// The pane in use.
    pub fn focus(&self) -> Pane {
        self.focus
    }

    /// The procedure chosen in the Waiting for approval pane.
    pub fn selected(&self) -> Option<String> {
        self.model
            .waiting()
            .get(self.selected)
            .map(|p| p.plan_id.clone())
    }

    /// Whether a procedure is open.
    pub fn is_open(&self) -> bool {
        matches!(self.screen, Screen::Open { .. })
    }

    /// Open `id` (after a new read).
    pub fn open(&mut self, id: String) {
        let lines = self.model.open_lines(&id, self.approvals);
        let plan = self.model.plan(&id);
        let state = plan.map(|p| st::shown_state(p, self.model.local.now));
        let hash = plan.map(|p| p.plan_hash.clone());
        self.screen = Screen::Open {
            id,
            state,
            hash,
            lines,
            banner: None,
            top: 0,
        };
    }

    /// After a read: the same procedure stays chosen, found by its id
    /// wherever it is now in the list; only when it is no longer waiting
    /// does the choice stay at its place (or the last one).
    pub fn after_read(&mut self) {
        let waiting = self.model.waiting();
        if let Some(i) = self
            .chosen
            .as_ref()
            .and_then(|id| waiting.iter().position(|p| &p.plan_id == id))
        {
            self.selected = i;
        }
        self.selected = self.selected.min(waiting.len().saturating_sub(1));
        self.chosen = waiting.get(self.selected).map(|p| p.plan_id.clone());
        let applying = self.model.applying();
        if let Some(i) = self
            .apply_chosen
            .as_ref()
            .and_then(|id| applying.iter().position(|p| &p.plan_id == id))
        {
            self.apply_selected = i;
        }
        self.apply_selected = self.apply_selected.min(applying.len().saturating_sub(1));
        self.apply_chosen = applying.get(self.apply_selected).map(|p| p.plan_id.clone());
        // An open Menu follows the read: its plan by its id, the entries
        // of now.
        if let Screen::Menu(m) = &self.screen {
            let plan = m.plan.as_ref().and_then(|p| self.chosen_of(&p.plan_id));
            let items = self.menu_items(plan.as_ref());
            if let Screen::Menu(m) = &mut self.screen {
                m.refresh(plan, items);
            }
        }
        self.make_all_plans();
        self.make_hand_offs();
    }

    /// Handle one key.
    pub fn key(&mut self, k: Key) -> Action {
        if matches!(k, Key::Ctrl('c' | 'z' | '\\')) {
            return Action::Quit;
        }
        match &mut self.screen {
            Screen::Main => self.main_key(k),
            Screen::Language { at } => {
                let last = LANGUAGE_CHOICES.len() - 1;
                match k {
                    Key::Up | Key::Char('k') => *at = at.saturating_sub(1),
                    Key::Down | Key::Char('j') => *at = (*at + 1).min(last),
                    Key::Home | Key::Char('g') => *at = 0,
                    Key::End | Key::Char('G') => *at = last,
                    Key::Enter => {
                        let lang = LANGUAGE_CHOICES[(*at).min(last)].0;
                        self.screen = Screen::Main;
                        return Action::Language(lang);
                    }
                    Key::Char('q') | Key::Esc | Key::Backspace => self.screen = Screen::Main,
                    _ => {}
                }
                Action::None
            }
            Screen::Menu(_) => self.menu_key(k),
            Screen::View(_) => self.view_key(k),
            Screen::Open { .. } if matches!(k, Key::Char('a' | 'x')) => {
                match (self.can_decide(), k) {
                    (Some((id, _)), Key::Char('a')) => Action::ReadApprove(id),
                    (Some((id, hash)), _) => Action::Reject(id, hash),
                    (None, _) => Action::None,
                }
            }
            Screen::Open { top, .. } | Screen::Help { top } | Screen::Notice { top, .. } => {
                let h = self.open_height;
                match k {
                    Key::Char('q') | Key::Esc | Key::Backspace => self.screen = Screen::Main,
                    Key::Char('?') => self.screen = Screen::Help { top: 0 },
                    // Put back in range when drawn.
                    k => scroll(top, k, usize::MAX / 2, h),
                }
                Action::None
            }
        }
    }

    /// A key in the Menu: only Enter on an entry does anything more
    /// than moving or going back, and what it does is in [`menu`].
    fn menu_key(&mut self, k: Key) -> Action {
        let Screen::Menu(m) = &mut self.screen else {
            return Action::None;
        };
        match k {
            Key::Char('q') | Key::Esc | Key::Backspace => self.screen = Screen::Main,
            Key::Char('?') => self.screen = Screen::Help { top: 0 },
            Key::Up | Key::Char('k') => m.step(false),
            Key::Down | Key::Char('j') => m.step(true),
            Key::Home | Key::Char('g') => m.at = 0,
            Key::End | Key::Char('G') => m.at = m.items.len().saturating_sub(1),
            Key::Enter => {
                let plan = m.plan.clone();
                let Some(item) = m.chosen() else {
                    return Action::None;
                };
                let id = plan.as_ref().map(|p| p.plan_id.clone());
                return match (item, plan) {
                    (menu::Item::ReadInFull, Some(p)) => Action::ReadApprove(p.plan_id),
                    (menu::Item::Reject, Some(p)) if p.hand_off.is_some() => {
                        if p.hand_off.as_ref().is_some_and(|x| x.stored) {
                            Action::RejectHandOff(p.plan_id)
                        } else {
                            Action::None
                        }
                    }
                    (menu::Item::Reject, Some(p)) => Action::Reject(p.plan_id, p.plan_hash),
                    (menu::Item::Rollback, Some(p)) => Action::Rollback(p.plan_id),
                    (menu::Item::Keep, Some(p)) => Action::Keep(p.plan_id),
                    (menu::Item::Second, Some(p)) => Action::Second(p.plan_id),
                    (menu::Item::Planner, Some(p)) => Action::Planner(p.plan_id),
                    (menu::Item::WriteOut, Some(p))
                        if p.hand_off.as_ref().is_some_and(|x| x.stored) =>
                    {
                        Action::WriteOut(p.plan_id)
                    }
                    (menu::Item::HandOffs, _) => {
                        self.show_hand_offs(None);
                        Action::None
                    }
                    (menu::Item::Pause, _) => Action::Pause,
                    (menu::Item::Resume, _) => Action::Resume,
                    (menu::Item::Check, _) => Action::Check,
                    (menu::Item::Integrity, _) => Action::Integrity,
                    (menu::Item::Audit, _) => Action::Audit,
                    (menu::Item::Details, _) => Action::Details,
                    (menu::Item::AllPlans, _) => {
                        self.show_all_plans(None, id);
                        Action::None
                    }
                    _ => Action::None,
                };
            }
            _ => {}
        }
        Action::None
    }

    /// A key on a page the Menu opened.
    fn view_key(&mut self, k: Key) -> Action {
        let h = self.open_height;
        let Screen::View(v) = &mut self.screen else {
            return Action::None;
        };
        let picks = v.picks.iter().any(Option::is_some);
        match (&v.kind, k) {
            (ViewKind::Details, Key::Char('r')) => return Action::ReadDetails,
            (ViewKind::Details, Key::Char('q') | Key::Esc | Key::Backspace)
            | (ViewKind::Said, Key::Char('q') | Key::Esc | Key::Backspace | Key::Enter) => {
                self.screen = Screen::Main;
                return Action::None;
            }
            _ => {}
        }
        match k {
            Key::Char('q') | Key::Esc | Key::Backspace => self.open_menu(),
            Key::Char('?') => self.screen = Screen::Help { top: 0 },
            Key::Char('f') => {
                if let ViewKind::AllPlans(f) = v.kind {
                    let chosen = v.chosen.clone();
                    self.show_all_plans(menu::next_filter(f), chosen);
                }
            }
            Key::Enter => {
                if let Some(id) = v.at().and_then(|a| v.picks[a].clone()) {
                    if v.kind == ViewKind::HandOffs {
                        // What `status` says of it, in the Menu with its
                        // entries; nothing is sent.
                        self.open_menu_for(&id);
                        return Action::None;
                    }
                    return Action::Open(id);
                }
            }
            k if picks => v.step(k, h),
            // Put back in range when drawn.
            k => scroll(&mut v.top, k, usize::MAX / 2, h),
        }
        Action::None
    }

    fn main_key(&mut self, k: Key) -> Action {
        let i = self.focus as usize;
        match k {
            Key::Char('q') => return Action::Quit,
            Key::Char('r') => return Action::Refresh,
            Key::Char('?') => self.screen = Screen::Help { top: 0 },
            Key::Char('m') => self.open_menu(),
            Key::Tab => self.focus = PANES[(i + 1) % PANES.len()],
            Key::BackTab => self.focus = PANES[(i + PANES.len() - 1) % PANES.len()],
            Key::Enter if matches!(self.focus, Pane::Server | Pane::Flow) => {
                return Action::Details;
            }
            Key::Enter if self.focus == Pane::Waiting => {
                if let Some(id) = self.selected() {
                    return Action::Open(id);
                }
            }
            Key::Enter if self.focus == Pane::Apply => {
                if let Some(id) = self.apply_selected() {
                    return Action::Open(id);
                }
            }
            k if self.focus == Pane::Apply && !self.model.applying().is_empty() => {
                let last = self.model.applying().len().saturating_sub(1);
                let h = self.heights[i].max(1);
                self.apply_selected = match k {
                    Key::Up | Key::Char('k') => self.apply_selected.saturating_sub(1),
                    Key::Down | Key::Char('j') => (self.apply_selected + 1).min(last),
                    Key::PageUp => self.apply_selected.saturating_sub(h),
                    Key::PageDown => (self.apply_selected + h).min(last),
                    Key::Home | Key::Char('g') => 0,
                    Key::End | Key::Char('G') => last,
                    _ => self.apply_selected,
                };
                self.apply_chosen = self.apply_selected();
            }
            k if self.focus == Pane::Waiting => {
                let n = self.model.waiting().len();
                let h = self.heights[i].max(1);
                let last = n.saturating_sub(1);
                self.selected = match k {
                    Key::Up | Key::Char('k') => self.selected.saturating_sub(1),
                    Key::Down | Key::Char('j') => (self.selected + 1).min(last),
                    Key::PageUp => self.selected.saturating_sub(h),
                    Key::PageDown => (self.selected + h).min(last),
                    Key::Home | Key::Char('g') => 0,
                    Key::End | Key::Char('G') => last,
                    _ => self.selected,
                };
                self.chosen = self.selected();
            }
            k => {
                let h = self.heights[i].max(1);
                // The content is wrapped when drawn; the top is put
                // back in range there.
                scroll(&mut self.tops[i], k, usize::MAX / 2, h);
            }
        }
        Action::None
    }

    /// A read happened: an open procedure that changed or went away is
    /// said so on its first line, and its content stays as it was.
    pub fn check_open(&mut self) {
        let now = self.model.local.now;
        let lang = self.lang;
        if let Screen::Open {
            id, state, banner, ..
        } = &mut self.screen
        {
            let current = self.model.plan(id).map(|p| st::shown_state(p, now));
            if current == *state {
                return;
            }
            *banner = Some(match current {
                Some(s) => fill(
                    t(lang, OPEN_CHANGED),
                    &[("state", &ident(&st::state_name(s)))],
                ),
                None => t(lang, OPEN_GONE).to_string(),
            });
        }
    }

    /// The rows of the screen for `size`, and where the cursor is.
    pub fn render(&mut self, size: Size, updated: Option<i64>) -> (Vec<Text>, Option<(u16, u16)>) {
        let (cols, rows) = (usize::from(size.cols), usize::from(size.rows));
        self.marks.clear();
        if size.cols < MIN_SIZE.cols || size.rows < MIN_SIZE.rows {
            return (self.too_small(cols, rows), None);
        }
        match self.screen.clone() {
            Screen::Main => self.render_main(cols, rows, updated),
            Screen::Language { at } => {
                let mut lines = vec![
                    Text::own(LANGUAGE_HEADING),
                    Text::own(LANGUAGE_HEADING_JA),
                    Text::own(""),
                ];
                let first = lines.len();
                for (i, (_, name)) in LANGUAGE_CHOICES.iter().enumerate() {
                    let mark = if i == at { "> " } else { "  " };
                    lines.push(Text::own(&format!("{mark}{name}")));
                }
                lines.push(Text::own(""));
                lines.push(Text::own(LANGUAGE_LATER));
                lines.push(Text::own(LANGUAGE_LATER_JA));
                let (out, _) =
                    self.render_page(cols, rows, LANGUAGE_TITLE, &lines, 0, KEYS_LANGUAGE);
                // The texts above the choices wrap on a narrow screen:
                // the cursor's row counts their rows as drawn.
                let above = wrapped(&lines[..first + at], cols - 4).len();
                let row = u16::try_from(1 + above).unwrap_or(0);
                (out, Some((row, 2)))
            }
            Screen::Open {
                id,
                lines,
                banner,
                top,
                ..
            } => {
                let title = fill(t(self.lang, T_PLAN), &[("plan_id", &ident(&id))]);
                let lines: Vec<Text> = banner.iter().map(|b| Text::own(b)).chain(lines).collect();
                let keys = if self.can_decide().is_some() {
                    approve::t(self.lang, approve::KEYS_OPEN)
                } else {
                    t(self.lang, KEYS_BACK)
                };
                let (out, top) = self.render_page(cols, rows, &title, &lines, top, keys);
                if let Screen::Open { top: t, .. } = &mut self.screen {
                    *t = top;
                }
                (out, None)
            }
            Screen::Notice { id, lines, top } => {
                let title = fill(t(self.lang, T_PLAN), &[("plan_id", &ident(&id))]);
                let keys = t(self.lang, KEYS_BACK);
                let (out, top) = self.render_page(cols, rows, &title, &lines, top, keys);
                if let Screen::Notice { top: t, .. } = &mut self.screen {
                    *t = top;
                }
                (out, None)
            }
            Screen::Help { top } => {
                let lines: Vec<Text> = self.help_lines().iter().map(|l| Text::own(l)).collect();
                let (title, keys) = (t(self.lang, T_HELP), t(self.lang, KEYS_BACK));
                let (out, top) = self.render_page(cols, rows, title, &lines, top, keys);
                self.screen = Screen::Help { top };
                (out, None)
            }
            Screen::Menu(m) => {
                let lang = self.lang;
                let h = rows - 3;
                let running = self.model.search_since(None).is_some();
                let (lines, at) = m.lines_in(lang, cols - 4, h, running);
                let top = at.saturating_sub(h.saturating_sub(1));
                let title = menu::t(lang, menu::T_MENU);
                let keys = menu::t(lang, menu::KEYS_MENU);
                let (out, top) = self.render_page(cols, rows, title, &lines, top, keys);
                let row = u16::try_from(1 + at.saturating_sub(top)).unwrap_or(0);
                (out, Some((row, 2)))
            }
            Screen::View(v) => self.render_view(cols, rows, v),
        }
    }

    /// A page the Menu opened: its pinned lines under the border, then
    /// the window of its lines; lines naming a plan have the mark of
    /// the chosen one.
    fn render_view(
        &mut self,
        cols: usize,
        rows: usize,
        mut v: View,
    ) -> (Vec<Text>, Option<(u16, u16)>) {
        let w = cols - 4;
        let pinned = wrapped(&v.pinned, w);
        let h = (rows - 3).saturating_sub(pinned.len()).max(1);
        self.open_height = h;
        let marks = !matches!(v.kind, ViewKind::Text | ViewKind::Details | ViewKind::Said);
        let at = v.at();
        let mut content = Vec::new();
        let mut first_of_at = None;
        for (i, l) in v.lines.iter().enumerate() {
            if !marks {
                content.extend(l.wrap(w));
                continue;
            }
            if Some(i) == at {
                first_of_at = Some(content.len());
            }
            for (j, r) in l.wrap(w.saturating_sub(2)).into_iter().enumerate() {
                let m = if j == 0 && Some(i) == at { "> " } else { "  " };
                content.push(Text::own(&format!("{m}{}", r.as_str())));
            }
        }
        let mut top = v.top;
        if let Some(f) = first_of_at {
            if f < top {
                top = f;
            } else if f >= top + h {
                top = f + 1 - h;
            }
        }
        top = top.min(content.len().saturating_sub(h));
        v.top = top;
        let more = top + h < content.len();
        let title = if more {
            format!("{} ({})", v.title, t(self.lang, MORE))
        } else {
            v.title.clone()
        };
        let mut out = vec![Text::own(&format!("+{}+", border_part(&title, cols - 2)))];
        for r in pinned.iter().take(rows - 3) {
            out.push(Text::own(&format!("| {} |", padded(r, w))));
        }
        let shown = (rows - 3).saturating_sub(pinned.len().min(rows - 3));
        let mut cursor = None;
        for (k, r) in window(&content, top, shown).iter().enumerate() {
            if first_of_at == Some(top + k) {
                cursor = Some((u16::try_from(out.len()).unwrap_or(0), 2));
            }
            out.push(Text::own(&format!("| {} |", padded(r, w))));
        }
        out.push(Text::own(&format!("+{}+", "-".repeat(cols - 2))));
        let keys = match v.kind {
            ViewKind::Text | ViewKind::Said => t(self.lang, KEYS_BACK),
            ViewKind::Details => words::t(self.lang, words::KEYS_DETAILS),
            ViewKind::AllPlans(_) => menu::t(self.lang, menu::KEYS_LIST),
            ViewKind::Pick | ViewKind::HandOffs => menu::t(self.lang, menu::KEYS_MENU),
        };
        out.push(self.key_line(cols, keys, None));
        self.screen = Screen::View(v);
        (out, cursor)
    }

    /// The lines of the help: the line `pezate --version` prints and
    /// where the commands are, then the keys and the other lines (with
    /// approvals offered, the line that says this screen only reads gives
    /// way to the lines on `a` and `x`), then the commands and where each
    /// is on this screen ([`help_commands`]), and where all are.
    fn help_lines(&self) -> Vec<String> {
        let lang = self.lang;
        let w = |e| words::t(lang, e).to_string();
        let mut out = vec![crate::version(), w(words::HELP_COMMANDS_AT), String::new()];
        for (key, l) in HELP_LINES {
            if *l == HELP_READ_ONLY && self.approvals {
                out.extend(HELP_APPROVE.iter().map(|(_, a)| t(lang, a).to_string()));
            } else {
                out.push(t(lang, l).to_string());
            }
            if *key == "dash.help_enter" {
                out.push(w(words::HELP_ENTER_DETAILS));
            }
        }
        out.push(String::new());
        out.push(w(words::HELP_COMMANDS_HEAD));
        out.extend(help_commands(lang, self.approvals));
        out.push(w(words::HELP_JSON));
        out.push(w(words::HELP_ALL_COMMANDS));
        out
    }

    fn too_small(&self, cols: usize, rows: usize) -> Vec<Text> {
        let lines = Text::own(t(self.lang, TOO_SMALL)).wrap(cols.max(2));
        let start = rows.saturating_sub(lines.len()) / 2;
        let mut out = vec![Text::own(""); start];
        for l in lines.into_iter().take(rows.saturating_sub(start)) {
            let pad = cols.saturating_sub(l.cols()) / 2;
            out.push(Text::own(&format!("{}{}", " ".repeat(pad), l.as_str())));
        }
        out
    }

    fn render_page(
        &mut self,
        cols: usize,
        rows: usize,
        title: &str,
        lines: &[Text],
        top: usize,
        keys: &str,
    ) -> (Vec<Text>, usize) {
        let w = cols - 4;
        let h = rows - 3;
        self.open_height = h;
        let content = wrapped(lines, w);
        let top = top.min(content.len().saturating_sub(h));
        let more = top + h < content.len();
        let title = if more {
            format!("{title} ({})", t(self.lang, MORE))
        } else {
            title.to_string()
        };
        let mut out = vec![Text::own(&format!("+{}+", border_part(&title, cols - 2)))];
        for r in window(&content, top, h) {
            out.push(Text::own(&format!("| {} |", padded(&r, w))));
        }
        out.push(Text::own(&format!("+{}+", "-".repeat(cols - 2))));
        out.push(self.key_line(cols, keys, None));
        (out, top)
    }

    fn key_line(&self, cols: usize, keys: &str, updated: Option<i64>) -> Text {
        let mut right = String::new();
        if let Some(at) = updated {
            right = fill(t(self.lang, UPDATED), &[("time", &stamp(at))]);
        }
        let legend = t(self.lang, LEGEND);
        let keys_w = pezate_i18n::width(keys) + 1;
        if cols > usize::from(MIN_SIZE.cols)
            && keys_w + pezate_i18n::width(legend) + pezate_i18n::width(&right) + 4 <= cols
        {
            right = format!("{legend}    {right}");
        }
        // Too wide: the time without the word, and only then nothing.
        if keys_w + pezate_i18n::width(&right) + 1 > cols {
            right = updated.map(stamp).unwrap_or_default();
        }
        if keys_w + pezate_i18n::width(&right) + 1 > cols {
            right.clear();
        }
        let gap = cols.saturating_sub(keys_w + pezate_i18n::width(&right));
        let line = format!(" {keys}{}{right}", " ".repeat(gap));
        Text::own(line.trim_end())
    }

    fn heights_for(rows: usize) -> [usize; 4] {
        // Server and Flow, Waiting, Apply, Events: 8, 5, 3 and 2 rows on
        // 24 rows; more rows are shared out.
        let extra = rows - 24;
        let q = extra / 4;
        [8 + q, 5 + q, 3 + q, 2 + extra - 3 * q]
    }

    fn render_main(
        &mut self,
        cols: usize,
        rows: usize,
        updated: Option<i64>,
    ) -> (Vec<Text>, Option<(u16, u16)>) {
        let [sf, wh, ah, eh] = Self::heights_for(rows);
        // The line at the top, when there is one, takes a row of Waiting
        // for approval.
        let top_line = self.model.top_line();
        let wh = wh - usize::from(top_line.is_some());
        let full = cols - 4;
        let left = (cols - 7) / 2;
        let right = cols - 7 - left;
        let stale = self.model.failure.is_some();
        let focus = self.focus;
        let lang = self.lang;
        let title = |pane: Pane, text: String, more: bool| {
            let mut t = String::new();
            if focus == pane {
                t.push_str("> ");
            }
            t.push_str(&text);
            if stale && pane != Pane::Events {
                t.push_str(&format!(" ({})", self::t(lang, NOT_CURRENT)));
            }
            if more {
                t.push_str(&format!(" ({})", self::t(lang, MORE)));
            }
            t
        };
        let mut out = Vec::new();
        let mut cursor = None;
        let mut marks = Vec::new();
        if let Some(line) = &top_line {
            let row = Text::own(&format!(" {line}"))
                .wrap(cols)
                .into_iter()
                .next()
                .unwrap_or_else(|| Text::own(""));
            out.push(row);
        }

        // Server and Flow, side by side.
        let server = wrapped(&self.model.server_lines(), left);
        let flow = wrapped(&self.model.flow_lines(), right);
        let st_top = self.clamp(Pane::Server, server.len(), sf);
        let fl_top = self.clamp(Pane::Flow, flow.len(), sf);
        let st_title = title(
            Pane::Server,
            t(lang, T_SERVER).into(),
            st_top + sf < server.len(),
        );
        let fl_title = title(Pane::Flow, t(lang, T_FLOW).into(), fl_top + sf < flow.len());
        let st_border = border_part(&st_title, left + 2);
        out.push(Text::own(&format!(
            "+{st_border}+{}+",
            border_part(&fl_title, right + 2),
        )));
        // The middle line, in bytes: the right line of Server and the
        // left line of Flow.
        let mid = 1 + st_border.len();
        let mut mids = Vec::new();
        for (l, r) in window(&server, st_top, sf)
            .iter()
            .zip(window(&flow, fl_top, sf))
        {
            let l = padded(l, left);
            mids.push(2 + l.len() + 1);
            out.push(Text::own(&format!("| {l} | {} |", padded(&r, right))));
        }
        if self.colour {
            let first = out.len() - mids.len() - 1;
            let len = out[first].as_str().len();
            match focus {
                Pane::Server => {
                    top_marks(&mut marks, first, (0, mid + 1), &st_title, left + 2);
                    for (k, m) in mids.iter().enumerate() {
                        line_marks(&mut marks, &out, first + 1 + k, &[0, *m]);
                    }
                }
                Pane::Flow => {
                    top_marks(&mut marks, first, (mid, len), &fl_title, right + 2);
                    for (k, m) in mids.iter().enumerate() {
                        let row = first + 1 + k;
                        let end = out[row].as_str().len().saturating_sub(1);
                        line_marks(&mut marks, &out, row, &[*m, end]);
                    }
                }
                _ => {}
            }
        }

        // Waiting for approval: the header stays, the procedures scroll
        // and every row of the chosen one stays in view.
        let (head_rows, plans) = self.model.waiting_rows(full - 2);
        let listed = !head_rows.is_empty();
        let mut content = Vec::new();
        let mut spans = Vec::new();
        for (i, rows) in plans.iter().enumerate() {
            let mark = if listed && i == self.selected && self.focus == Pane::Waiting {
                "> "
            } else {
                "  "
            };
            spans.push((content.len(), rows.len()));
            for (j, r) in rows.iter().enumerate() {
                let m = if j == 0 { mark } else { "  " };
                content.push(Text::own(&format!("{m}{}", r.as_str())));
            }
        }
        let head_rows: Vec<Text> = head_rows
            .iter()
            .map(|r| Text::own(&format!("  {}", r.as_str())))
            .collect();
        // The line of the stored hand-offs, under the list; one row of
        // the list is always kept.
        let stored = if self.approvals {
            self.model.stored_hand_offs()
        } else {
            0
        };
        let note = if stored > 0 {
            Text::own(&fill(t(lang, T_HAND_OFFS), &[("n", &stored.to_string())])).wrap(full)
        } else {
            Vec::new()
        };
        let head_h = head_rows.len().min(wh);
        let note_h = note.len().min((wh - head_h).saturating_sub(1));
        let body_h = wh.saturating_sub(head_rows.len() + note_h).max(1);
        self.heights[Pane::Waiting as usize] = body_h;
        let mut top = self.tops[Pane::Waiting as usize];
        if let (true, Some(&(s, len))) = (listed, spans.get(self.selected)) {
            if s < top {
                top = s;
            } else if s + len > top + body_h {
                top = (s + len).saturating_sub(body_h).min(s);
            }
        }
        top = top.min(content.len().saturating_sub(body_h));
        self.tops[Pane::Waiting as usize] = top;
        let wtitle = if self.model.good.is_some() {
            fill(
                t(lang, T_WAITING),
                &[("n", &self.model.waiting().len().to_string())],
            )
        } else {
            t(lang, T_WAITING_UNREAD).to_string()
        };
        let wtitle = title(Pane::Waiting, wtitle, top + body_h < content.len());
        let first = out.len();
        out.push(Text::own(&format!("+{}+", border_part(&wtitle, cols - 2))));
        for r in head_rows.iter().take(wh) {
            out.push(Text::own(&format!("| {} |", padded(r, full))));
        }
        let shown = wh - head_h - note_h;
        for (k, r) in window(&content, top, shown).iter().enumerate() {
            if listed
                && self.focus == Pane::Waiting
                && spans.get(self.selected).map(|(s, _)| *s) == Some(top + k)
            {
                let row = out.len();
                cursor = Some((u16::try_from(row).unwrap_or(0), 2));
            }
            out.push(Text::own(&format!("| {} |", padded(r, full))));
        }
        for r in note.iter().take(note_h) {
            out.push(Text::own(&format!("| {} |", padded(r, full))));
        }
        if self.colour && focus == Pane::Waiting {
            pane_marks(&mut marks, &out, first, &wtitle, cols - 2);
        }

        // Apply and rollback: when procedures are listed, the chosen
        // one has the mark and all its rows stay in view.
        let listed = !self.model.applying().is_empty();
        let lines = self.model.apply_lines();
        let mut content = Vec::new();
        let mut span = None;
        for (i, l) in lines.iter().enumerate() {
            if !listed {
                content.extend(l.wrap(full));
                continue;
            }
            let chosen = i == self.apply_selected && self.focus == Pane::Apply;
            let rows = l.wrap(full - 2);
            if chosen {
                span = Some((content.len(), rows.len()));
            }
            for (j, r) in rows.iter().enumerate() {
                let m = if j == 0 && chosen { "> " } else { "  " };
                content.push(Text::own(&format!("{m}{}", r.as_str())));
            }
        }
        let i = Pane::Apply as usize;
        self.heights[i] = ah;
        let mut top = self.tops[i];
        if let Some((s, len)) = span {
            if s < top {
                top = s;
            } else if s + len > top + ah {
                top = (s + len).saturating_sub(ah).min(s);
            }
        }
        top = top.min(content.len().saturating_sub(ah));
        self.tops[i] = top;
        let atitle = title(
            Pane::Apply,
            t(lang, T_APPLY).into(),
            top + ah < content.len(),
        );
        let first = out.len();
        out.push(Text::own(&format!("+{}+", border_part(&atitle, cols - 2))));
        for (k, r) in window(&content, top, ah).iter().enumerate() {
            if span.map(|(s, _)| s) == Some(top + k) {
                cursor = Some((u16::try_from(out.len()).unwrap_or(0), 2));
            }
            out.push(Text::own(&format!("| {} |", padded(r, full))));
        }
        if self.colour && focus == Pane::Apply {
            pane_marks(&mut marks, &out, first, &atitle, cols - 2);
        }

        // Recent events.
        let content = wrapped(&self.model.event_lines(), full);
        let top = self.clamp(Pane::Events, content.len(), eh);
        let etitle = title(
            Pane::Events,
            t(lang, T_EVENTS).into(),
            top + eh < content.len(),
        );
        let first = out.len();
        out.push(Text::own(&format!("+{}+", border_part(&etitle, cols - 2))));
        for r in window(&content, top, eh) {
            out.push(Text::own(&format!("| {} |", padded(&r, full))));
        }
        if self.colour && focus == Pane::Events {
            pane_marks(&mut marks, &out, first, &etitle, cols - 2);
        }
        // The bottom line is not marked: for every other pane it is the
        // top line of the next one.
        out.push(Text::own(&format!("+{}+", "-".repeat(cols - 2))));
        out.push(self.key_line(cols, t(lang, KEYS_MAIN), updated));
        self.marks = marks;
        (out, cursor)
    }

    /// Put the top of `pane` back in range for `len` rows shown `h` at a
    /// time; remember `h`.
    fn clamp(&mut self, pane: Pane, len: usize, h: usize) -> usize {
        let i = pane as usize;
        self.heights[i] = h;
        self.tops[i] = self.tops[i].min(len.saturating_sub(h));
        self.tops[i]
    }
}

/// The help's list of commands in `lang`: for each command, where it is
/// on this screen, from the names of the Menu's entries; with
/// `approvals` false, a command not offered on this screen is to be
/// typed after leaving it. The command's column is 33 columns wide (32
/// in Japanese), after two spaces. A command in more places has one more
/// row for each, under its own, with approvals offered
/// ([`words::COMMANDS_ALSO`]).
pub fn help_commands(lang: Lang, approvals: bool) -> Vec<String> {
    let col: usize = if lang == Lang::Ja { 32 } else { 33 };
    let place_of = |place: &'static str, item: &'static str| {
        fill(words::t(lang, place), &[("item", menu::t(lang, item))])
    };
    words::COMMANDS
        .iter()
        .flat_map(|(command, place, item)| {
            let here = approvals
                || [words::HELP_AT_HELP, words::HELP_AT_NOT_HERE].contains(place)
                || [menu::DETAILS, menu::ALL_PLANS].contains(item);
            let text = if here {
                place_of(place, item)
            } else {
                words::t(lang, words::HELP_AT_NOT_HERE).to_string()
            };
            let pad = col.saturating_sub(pezate_i18n::width(command)).max(1);
            let mut rows = vec![format!("  {command}{}{text}", " ".repeat(pad))];
            if approvals {
                rows.extend(
                    words::COMMANDS_ALSO
                        .iter()
                        .filter(|(c, _, _)| c == command)
                        .map(|(_, place, item)| {
                            format!("  {}{}", " ".repeat(col), place_of(place, item))
                        }),
                );
            }
            rows
        })
        .collect()
}

/// Move `top` by the key `k` in `n` rows shown `h` at a time.
fn scroll(top: &mut usize, k: Key, n: usize, h: usize) {
    let last = n.saturating_sub(h);
    *top = match k {
        Key::Up | Key::Char('k') => top.saturating_sub(1),
        Key::Down | Key::Char('j') => (*top + 1).min(last),
        Key::PageUp => top.saturating_sub(h),
        Key::PageDown | Key::Char(' ') => (*top + h).min(last),
        Key::Home | Key::Char('g') => 0,
        Key::End | Key::Char('G') => last,
        _ => *top,
    };
}

/// The full screen on `dev` until a key ends it or the terminal goes
/// away; `first` is the read made before it. `now` is the clock the
/// reads are timed by (the device's in tests). Gives the device back
/// after giving the terminal back.
pub fn run<D: Device, S: Source>(
    dev: D,
    src: &mut S,
    first: Snapshot,
    interval: Duration,
    now: impl FnMut() -> Instant,
) -> io::Result<D> {
    run_with::<D, S, approve::ReadOnly>(dev, src, first, interval, now, None, pezate_i18n::Lang::En)
}

/// [`run`], and with `dec` the first approval and the rejection of an
/// open procedure ([`approve`]), their texts in `lang`. While a decision is made, the reads
/// stop; the panes are read again right after it.
pub fn run_with<
    D: Device,
    S: Source,
    A: approve::Decider + menu::Commands + signed::Signer + second::Seconder + write_out::Writer,
>(
    dev: D,
    src: &mut S,
    first: Snapshot,
    interval: Duration,
    now: impl FnMut() -> Instant,
    dec: Option<&mut A>,
    lang: pezate_i18n::Lang,
) -> io::Result<D> {
    let start = Start {
        lang,
        colour: false,
        save_language: None,
    };
    run_full(dev, src, first, interval, now, dec, start)
}

/// How [`run_full`] begins.
pub struct Start<'a> {
    /// The display language, until one is chosen on the screen.
    pub lang: Lang,
    /// The pane in use in colour ([`App::set_colour`]); `false` with
    /// `NO_COLOR` ([`colour_allowed`]).
    pub colour: bool,
    /// When given and [`Start::lang`] is offered ([`language_offered`]),
    /// the display language is asked first, once, with the choice on
    /// [`Start::lang`] ([`App::ask_language`]), and the language chosen
    /// there, and only
    /// that, is given to it to be saved: the `pezate` command gives
    /// [`crate::language::save_as_person`] only when the caller is not
    /// root, has no language file ([`crate::language::missing`]) and
    /// the locale is UTF-8
    /// ([`crate::language::Locale::first_page_allowed`]). Its error code is put in Recent events. Esc on that page, the
    /// keys that end and the end of input save nothing.
    pub save_language: Option<&'a mut dyn FnMut(Lang) -> Result<(), &'static str>>,
}

/// Whether the screen may use colour: `NO_COLOR` (its value in the
/// environment) is unset or empty, as <https://no-color.org/> asks.
/// `TERM=dumb` and a standard input or output that is not a terminal
/// never reach the full screen ([`form`]).
pub fn colour_allowed(no_color: Option<&std::ffi::OsStr>) -> bool {
    no_color.is_none_or(|v| v.is_empty())
}

/// [`run_with`], begun as `start` says.
pub fn run_full<
    D: Device,
    S: Source,
    A: approve::Decider + menu::Commands + signed::Signer + second::Seconder + write_out::Writer,
>(
    dev: D,
    src: &mut S,
    first: Snapshot,
    interval: Duration,
    mut now: impl FnMut() -> Instant,
    mut dec: Option<&mut A>,
    start: Start<'_>,
) -> io::Result<D> {
    let Start {
        mut lang,
        colour,
        mut save_language,
    } = start;
    let mut term = Term::enter(dev)?;
    let mut model = Model::new();
    model.set_lang(lang);
    model.update(first, &*src);
    let mut app = App::new(model);
    app.set_lang(lang);
    app.set_colour(colour);
    if dec.is_some() {
        app.allow_approvals();
    }
    app.after_read();
    // Asked only in a language the page offers; else the saver is
    // dropped and nothing is ever saved in this run.
    if save_language.is_some() && !app.ask_language(lang) {
        save_language = None;
    }
    let mut last_read = now();
    let mut next = last_read + interval;
    paint(&mut term, &mut app)?;
    loop {
        let left = next.saturating_duration_since(now());
        let mut read_now = left.is_zero();
        let mut open = None;
        let mut details_again = false;
        if !read_now {
            match term.next_event(Some(left))? {
                Event::Timeout | Event::Paste(_) => {}
                Event::Closed => break,
                Event::Resize(_) => {}
                Event::Key(k) => match app.key(k) {
                    Action::Quit => break,
                    Action::None => {}
                    Action::Language(chosen) => {
                        // Asked once: the page is not shown again.
                        if let Some(save) = save_language.take() {
                            if let Err(code) = save(chosen) {
                                let line = crate::setup::not_saved_line_in(chosen, code);
                                app.model.push(st::now(), None, line);
                            }
                            lang = chosen;
                            app.set_lang(lang);
                        }
                    }
                    Action::Refresh => read_now = now().duration_since(last_read) >= REFRESH_MIN,
                    Action::Open(id) => {
                        read_now = true;
                        open = Some(id);
                    }
                    Action::ReadApprove(id) => {
                        let known = app.model.plan_ids();
                        if let Some(d) = dec.as_deref_mut() {
                            let around = approve::Around {
                                known: &known,
                                interval,
                                lang,
                                now: &mut now,
                            };
                            let (t, out) = approve::approve(term, d, &id, around)?;
                            term = t;
                            app.after_decision(&id, out);
                        }
                        read_now = true;
                    }
                    Action::Reject(id, hash) => {
                        if let Some(d) = dec.as_deref_mut() {
                            let (t, out) = approve::reject(term, d, &id, &hash, lang)?;
                            term = t;
                            app.after_decision(&id, out);
                        }
                        read_now = true;
                    }
                    Action::RejectHandOff(id) => {
                        if let Some(d) = dec.as_deref_mut() {
                            let (t, out) = approve::reject_hand_off(term, d, &id, lang)?;
                            term = t;
                            app.after_decision(&id, out);
                        }
                        read_now = true;
                    }
                    Action::Rollback(id) => {
                        if let Some(d) = dec.as_deref_mut() {
                            let clock = signed::Clock {
                                lang,
                                now: &mut now,
                                wall: st::now,
                            };
                            let (t, out, rolled) = signed::rollback(term, d, &id, clock)?;
                            term = t;
                            app.after_rollback(&id, rolled);
                            app.after_decision(&id, out);
                        }
                        read_now = true;
                    }
                    Action::Keep(id) => {
                        if let Some(d) = dec.as_deref_mut() {
                            let clock = signed::Clock {
                                lang,
                                now: &mut now,
                                wall: st::now,
                            };
                            let (t, out) = signed::keep(term, d, &id, clock)?;
                            term = t;
                            app.after_decision(&id, out);
                        }
                        read_now = true;
                    }
                    Action::Second(id) => {
                        if let Some(d) = dec.as_deref_mut() {
                            let clock = signed::Clock {
                                lang,
                                now: &mut now,
                                wall: st::now,
                            };
                            let (t, out) = second::second(term, d, &id, clock)?;
                            term = t;
                            app.after_decision(&id, out);
                        }
                        read_now = true;
                    }
                    Action::Pause => {
                        if let Some(d) = dec.as_deref_mut() {
                            let (t, _) = menu::pause(term, d, lang)?;
                            term = t;
                            app.back_to_main();
                        }
                        read_now = true;
                    }
                    Action::Resume => {
                        if let Some(d) = dec.as_deref_mut() {
                            let before = app.paused_lines();
                            let (t, ended) = menu::resume(term, d, &before, lang)?;
                            term = t;
                            app.after_resume(ended);
                        }
                        read_now = true;
                    }
                    Action::Check => {
                        // The units are read again now (a search may have
                        // begun since the last read), and again after the
                        // yes, before anything is sent.
                        let fresh = src.local();
                        if let Some(since) = app.model.search_since(Some(&fresh.units)) {
                            app.model.watch_search(fresh.now);
                            app.show_already(since, fresh.now);
                        } else if let Some(d) = dec.as_deref_mut() {
                            let mut at = fresh.now;
                            let model = &app.model;
                            let mut running = || {
                                let f = src.local();
                                at = f.now;
                                (model.search_since(Some(&f.units)), f.now)
                            };
                            let (t, checked) = menu::check(term, d, lang, &mut running)?;
                            term = t;
                            app.back_to_main();
                            match checked {
                                menu::Checked::Started => app.model.watch_search(at),
                                menu::Checked::Running(_) => app.model.watch_search(at),
                                menu::Checked::No | menu::Checked::Refused => {}
                            }
                        }
                        read_now = true;
                    }
                    Action::Details => {
                        let more = src.status_more(app.model.failure());
                        app.show_details(&more, false);
                    }
                    Action::ReadDetails => {
                        read_now = now().duration_since(last_read) >= REFRESH_MIN;
                        details_again = true;
                    }
                    Action::Integrity => {
                        if let Some(d) = dec.as_deref_mut() {
                            let title = menu::t(lang, menu::INTEGRITY);
                            match d.integrity() {
                                // Its first two lines stay in view: the
                                // scan, and that a package check is a
                                // hint, not a proof.
                                Ok(text) => app.show_text(title, &lines_of(&text), 2),
                                Err(e) => app.show_text(title, &lines_of(&e), 0),
                            }
                        }
                    }
                    Action::Audit => {
                        if let Some(d) = dec.as_deref_mut() {
                            let title = menu::t(lang, menu::AUDIT);
                            app.show_text(title, &[menu::t(lang, menu::CHECKING).to_string()], 0);
                            paint(&mut term, &mut app)?;
                            let (text, code) = d.audit();
                            let mut lines = vec![menu::audit_label(code).to_string()];
                            lines.extend(lines_of(&text));
                            app.show_text(title, &lines, 1);
                        }
                    }
                    Action::WriteOut(id) => {
                        if let Some(d) = dec.as_deref_mut() {
                            term = write_out::write_out(term, d, &id, lang)?;
                            app.back_to_main();
                        }
                        read_now = true;
                    }
                    Action::Planner(id) => {
                        if let Some(d) = dec.as_deref_mut() {
                            let got = d.planner_record(&id);
                            let pinned = usize::from(got.is_some());
                            let lines = menu::planner_lines(&id, got, lang);
                            app.show_text(menu::t(lang, menu::PLANNER), &lines, pinned);
                        }
                    }
                },
            }
            read_now |= next.saturating_duration_since(now()).is_zero();
        }
        if read_now {
            let snap = read(src);
            app.model.update(snap, &*src);
            app.after_read();
            app.check_open();
            last_read = now();
            next = last_read + interval;
        }
        if let Some(id) = open {
            app.open(id);
        }
        if details_again {
            let more = src.status_more(app.model.failure());
            app.show_details(&more, true);
        }
        paint(&mut term, &mut app)?;
    }
    Ok(term.hand_back()?.into_device())
}

/// The lines of `text`.
fn lines_of(text: &str) -> Vec<String> {
    text.lines().map(str::to_string).collect()
}

fn paint<D: Device>(term: &mut Term<D>, app: &mut App) -> io::Result<()> {
    let Some(size) = term.size() else {
        return Ok(());
    };
    let updated = app.model.good_at;
    let (rows, cursor) = app.render(size, updated);
    term.paint_marked(&rows, app.marks(), cursor)
}

#[path = "dashboard_approve.rs"]
pub mod approve;

#[path = "dashboard_menu.rs"]
pub mod menu;

#[path = "dashboard_signed.rs"]
pub mod signed;

#[path = "dashboard_second.rs"]
pub mod second;

#[path = "dashboard_write_out.rs"]
pub mod write_out;

#[path = "dashboard_words.rs"]
pub mod words;

#[cfg(test)]
#[path = "dashboard_tests.rs"]
mod tests;

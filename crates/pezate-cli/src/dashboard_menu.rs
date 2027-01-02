// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The Menu of `pezate dashboard` (key `m`), and the commands it runs
//! that need no signature: `pause`, `resume`, `check`, and the views
//! that only read (`list`, `integrity`, `audit`, `audit --planner`).
//!
//! # What is sent
//!
//! Opening the Menu, moving in it, closing it, and Enter on an entry
//! that opens a page send nothing. The requests are those of the
//! command line, through the same functions ([`Commands`], given by the
//! `pezate` command; this module builds no request and reads no reply):
//!
//! - `Pause new plans`: the explanation, then `Pause new plans? [y/N]`
//!   in line form, after the terminal was given back, through
//!   [`pezate_term::Lent::confirm`] (what was typed before the question
//!   is dropped; only `y`, `Y` or `yes` is a yes, Enter alone is no).
//!   On a yes, what `pezate pause` sends, once; the line it prints
//!   (`Paused.` in the display language, [`PAUSED`]).
//! - `Resume` (only while paused): who paused and since when, or the
//!   code the executor paused itself with, then `Resume? [y/N]` in the
//!   same way (the question says that approved plans can start); on a
//!   yes, what `pezate resume` sends (no signature), and [`RESUMED`]. A
//!   refusal with `host_blocked` lists the plans that hold the host
//!   ([`blocked_plans`]), and each listed plan can be opened.
//! - `Look for updates now`: [`CHECK_ASK`] in the same way; on a yes,
//!   what `pezate check` sends (it only brings forward what the timers
//!   do), once, and its result; any other answer sends nothing
//!   ([`NOT_STARTED`]). While a search for updates goes on (the
//!   fetcher's, the collector's or the planner's unit is active,
//!   whoever started it), nothing is asked and nothing is sent: the
//!   entry is marked [`CHECK_RUNNING`], and choosing it, or a yes given
//!   while one began, shows that it goes on ([`already_lines`]).
//! - `Details`: what `pezate status` prints, with the warnings first,
//!   from the last read; no request.
//! - `All plans`: the text of `pezate list` for the same `list` answer
//!   the panes were drawn from ([`all_plans`]); no request.
//! - `Programs found by the scan`, `Check the audit log`, `Show the
//!   planner's record`: the text of `pezate integrity`, `pezate audit`
//!   and `pezate audit --planner <plan_id>`, only when chosen. The
//!   planner's record is read only by root (its files are the planner
//!   user's, mode 0600): for anyone else nothing is read, and the line
//!   to type is shown. No sudo is ever run.
//!
//! For the plan chosen in the pane in use (Waiting for approval, or
//! Apply and rollback), a plan waiting for its first approval has `Read
//! in full` and `Reject` (the `a` and `x` of an open plan); a plan
//! waiting for its second approval has `Second approval` (signed,
//! [`super::second`]) and `Reject`; a plan in
//! `verifying`, `done` or `needs_attention` has `Roll back this plan`,
//! and one the last `status` says may be kept has `Keep it as it is`
//! (both signed, [`super::signed`]); a plan being rolled back has no
//! entry, only [`ROLLING_BACK`], and one rolled back from this screen is
//! not offered a rollback again unless its answer was seen (then
//! [`super::signed::ROLLED_HERE_STOP`] over it after an end in
//! `needs_attention`); every plan has `Show the planner's
//! record`. A stored hand-off (Depth-B, prepared for a person to run),
//! chosen from `Plans prepared for you to run` ([`HAND_OFFS`], offered
//! when the last `status` lists one), has `Write it out as files`
//! ([`super::write_out`]) and `Reject`
//! ([`super::approve::reject_hand_off`]) while it is `stored`, then
//! `Show the planner's record`, under what `status` says of it. The
//! entries are followed by [`SETUP_LINE`]: the screen never raises its
//! rights. When a new read takes away the chosen entry, the choice
//! falls on `All plans`, which sends nothing.
//!
//! Below [`SETUP_LINE`], never above it, a line with the command of
//! the chosen entry at its right end, and the entry's description
//! under that line, one to three rows ([`super::words::ABOUT`], [`Menu::lines_in`]). When
//! they do not all fit, the line and the first row only (the first two
//! for `Check the audit log`, whose second row must not be left out);
//! when that does not fit either, nothing: the entries are never pushed
//! out.
//!
//! Every value shown (plan ids, states, codes, user names, the texts of
//! the commands) has been escaped by the command line's functions, and
//! is drawn through [`pezate_term::Text`].
//!
//! The texts of [`KEYED`] are shown in the display language.

use std::io;

use pezate_i18n::Lang;
use pezate_ipc::{ExecStatus, PlanStatus, State};
use pezate_render::ident;
use pezate_term::{Device, Lent, Term, Text};

use crate::status as st;

/// The Menu's title.
pub const T_MENU: &str = "Menu";
/// The line over the entries of the chosen plan.
pub const PLAN_HEAD: &str = "Plan {plan_id}   {state}";
/// The line over the entries of the whole server.
pub const SERVER_HEAD: &str = "This server";
/// Read a plan waiting for its first approval in full, to approve it.
pub const READ_IN_FULL: &str = "Read in full";
/// Reject a plan waiting for its first approval.
pub const REJECT: &str = "Reject";
/// `pezate approve --dangerous <plan_id>`, from the Menu only.
pub const SECOND: &str = "Second approval";
/// `pezate rollback <plan_id>`, from the Menu only.
pub const ROLLBACK: &str = "Roll back this plan";
/// `pezate keep <plan_id>`, from the Menu only.
pub const KEEP: &str = "Keep it as it is";
/// `pezate audit --planner <plan_id>`.
pub const PLANNER: &str = "Show the planner's record";
/// `pezate hand-off <plan_id> --out <dir>`, from the Menu only.
pub const WRITE_OUT: &str = "Write it out as files";
/// The stored hand-offs, each to be chosen.
pub const HAND_OFFS: &str = "Plans prepared for you to run";
/// `pezate pause`.
pub const PAUSE: &str = "Pause new plans";
/// `pezate resume`.
pub const RESUME: &str = "Resume";
/// `pezate check`.
pub const CHECK: &str = "Look for updates now";
/// `pezate list`.
pub const ALL_PLANS: &str = "All plans";
/// `pezate integrity`.
pub const INTEGRITY: &str = "Programs found by the scan";
/// `pezate audit`.
pub const AUDIT: &str = "Check the audit log";
/// `pezate status`, with the warnings first: the Details page.
pub const DETAILS: &str = "Details";
/// [`CHECK`] while a search for updates goes on.
pub const CHECK_RUNNING: &str = "Look for updates now (running)";
/// The last line of the Menu.
pub const SETUP_LINE: &str = "To change the settings, leave this screen and type: pezate setup";
/// The line in place of the entries of a plan being rolled back.
pub const ROLLING_BACK: &str = "This plan is being rolled back. Do not start it again.";
/// The keys of the Menu and of a list to open plans from.
pub const KEYS_MENU: &str = "Up/Down Choose  Enter Open  q Back  ? Help";
/// The keys of All plans.
pub const KEYS_LIST: &str = "Up/Down Choose  Enter Open  f State  q Back  ? Help";
/// What pausing does, before its question.
pub const PAUSE_ABOUT: &str = "No approved plan starts until you resume. A plan that is already running is not stopped; if its health check fails, it is still rolled back.";
/// The question of a pause.
pub const PAUSE_ASK: &str = "Pause new plans?";
/// The answer to the pause was not yes.
pub const NOT_PAUSED: &str = "not paused";
/// Who paused, and since when.
pub const PAUSED_BY: &str = "Paused by {who} since {time}.";
/// The executor paused itself.
pub const PAUSED_ITSELF: &str = "pezate paused itself ({code}). Find out why before you resume.";
/// The question of a resume.
pub const RESUME_ASK: &str = "Resume? Approved plans can start right away.";
/// The answer to the resume was not yes.
pub const NOT_RESUMED_ANSWER: &str = "not resumed";
/// A resume refused with `host_blocked`, before the plans it names.
pub const NOT_RESUMED: &str = "Not resumed. These plans need a person first:";
/// The question of a check.
pub const CHECK_ASK: &str = "Look for updates now? pezate downloads the security data and scans this server in the background.";
/// The answer to the check was not yes.
pub const NOT_STARTED: &str = "not started";
/// The line of `pezate pause` once the executor paused.
pub const PAUSED: &str = "Paused.";
/// The line of `pezate resume` once the executor resumed.
pub const RESUMED: &str = "Resumed.";
/// The start of the fetcher and the scanner was asked for.
pub const STARTED: &str = "Started. Progress and the result appear at the top of the dashboard.";
/// `check_rate_limited`.
pub const RATE_LIMITED: &str =
    "Not started: this runs at most once in 10 minutes. Try again later.";
/// The title of All plans, with the number of plans it lists.
pub const T_ALL_PLANS: &str = "All plans ({n})";
/// The first line of All plans without a state chosen.
pub const FILTER_ALL: &str = "State: all but superseded and expired (f chooses a state)";
/// The first line of All plans with a state chosen.
pub const FILTER_ONE: &str = "State: {state} (f chooses another)";
/// While the audit log is checked.
pub const CHECKING: &str = "Checking...";
/// The planner's record needs root.
pub const PLANNER_ROOT: &str = "Only root can read the planner's record: its files belong to the planner's user, mode 0600. This screen does not run sudo. To read it, leave this screen and type:";

/// The key and English text of the fixed lines of this module that the
/// tables of `pezate-i18n` carry (under `dash.`).
pub const KEYED: &[(&str, &str)] = &[
    ("dash.menu_title", T_MENU),
    ("dash.menu_plan", PLAN_HEAD),
    ("dash.menu_server", SERVER_HEAD),
    ("dash.menu_read_in_full", READ_IN_FULL),
    ("dash.menu_reject", REJECT),
    ("dash.menu_planner", PLANNER),
    ("dash.menu_rollback", ROLLBACK),
    ("dash.menu_second", SECOND),
    ("dash.menu_keep", KEEP),
    ("dash.menu_write_out", WRITE_OUT),
    ("dash.menu_hand_offs", HAND_OFFS),
    ("dash.menu_pause", PAUSE),
    ("dash.menu_resume", RESUME),
    ("dash.menu_check", CHECK),
    ("dash.menu_all_plans", ALL_PLANS),
    ("dash.menu_integrity", INTEGRITY),
    ("dash.menu_audit", AUDIT),
    ("dash.menu_details", DETAILS),
    ("dash.menu_check_running", CHECK_RUNNING),
    ("dash.menu_setup", SETUP_LINE),
    ("dash.menu_rolling_back", ROLLING_BACK),
    ("dash.keys_menu", KEYS_MENU),
    ("dash.keys_list", KEYS_LIST),
    ("dash.pause_about", PAUSE_ABOUT),
    ("dash.pause_ask", PAUSE_ASK),
    ("dash.not_paused", NOT_PAUSED),
    ("dash.paused_by", PAUSED_BY),
    ("dash.paused_itself", PAUSED_ITSELF),
    ("dash.resume_ask", RESUME_ASK),
    ("dash.not_resumed_answer", NOT_RESUMED_ANSWER),
    ("dash.not_resumed", NOT_RESUMED),
    ("dash.check_started", STARTED),
    ("dash.check_rate_limited", RATE_LIMITED),
    ("dash.all_plans_title", T_ALL_PLANS),
    ("dash.filter_all", FILTER_ALL),
    ("dash.filter_one", FILTER_ONE),
    ("dash.checking", CHECKING),
    ("dash.planner_root", PLANNER_ROOT),
    ("dash.check_ask", CHECK_ASK),
    ("dash.not_started_answer", NOT_STARTED),
    ("dash.paused_done", PAUSED),
    ("dash.resumed_done", RESUMED),
];

/// The ASCII words each translation of [`KEYED`] keeps as they are.
pub const VERBATIM: &[&str] = &["pezate setup", "sudo", "0600", "Enter"];

/// `english` (a text of [`KEYED`]) in `lang`.
pub fn t(lang: Lang, english: &'static str) -> &'static str {
    pezate_i18n::tr_en(lang, KEYED, english)
}

/// The commands of the Menu: the functions of `pezate pause`, `resume`,
/// `check`, `integrity`, `audit` and `audit --planner`, called as those
/// commands call them, with the same request. The `pezate` command
/// gives the real one.
pub trait Commands {
    /// Send what `pezate pause` sends; the line it prints, or its error
    /// line.
    fn pause(&mut self) -> Result<String, String>;
    /// Send what `pezate resume` sends; the line it prints, or the
    /// executor's refusal line as it came (`executor refused: <code>
    /// (<detail>)`).
    fn resume(&mut self) -> Result<String, String>;
    /// Send what `pezate check` sends; the text it prints (in `lang`),
    /// or its error with its fixed advice.
    fn check(&mut self, lang: Lang) -> Result<String, String>;
    /// What `pezate integrity` prints, or its error.
    fn integrity(&mut self) -> Result<String, String>;
    /// What `pezate audit` prints, and its exit status.
    fn audit(&mut self) -> (String, u8);
    /// What `pezate audit --planner <plan_id>` prints and its exit
    /// status; `None`, with nothing read, when this process is not root.
    fn planner_record(&mut self, plan_id: &str) -> Option<(String, u8)>;
}

impl Commands for super::approve::ReadOnly {
    fn pause(&mut self) -> Result<String, String> {
        match *self {}
    }
    fn resume(&mut self) -> Result<String, String> {
        match *self {}
    }
    fn check(&mut self, _: Lang) -> Result<String, String> {
        match *self {}
    }
    fn integrity(&mut self) -> Result<String, String> {
        match *self {}
    }
    fn audit(&mut self) -> (String, u8) {
        match *self {}
    }
    fn planner_record(&mut self, _: &str) -> Option<(String, u8)> {
        match *self {}
    }
}

/// An entry of the Menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Item {
    /// Read the chosen plan in full, to approve it (as `a`).
    ReadInFull,
    /// Reject the chosen plan (as `x` for a plan that waits for its
    /// first approval).
    Reject,
    /// The second approval of the chosen plan
    /// ([`super::second::second`]).
    Second,
    /// Roll the chosen plan back ([`super::signed::rollback`]).
    Rollback,
    /// Keep the chosen plan as it is ([`super::signed::keep`]).
    Keep,
    /// The planner's record of the chosen plan.
    Planner,
    /// Write the chosen hand-off out as files
    /// ([`super::write_out::write_out`]).
    WriteOut,
    /// The stored hand-offs, each to be chosen.
    HandOffs,
    /// `pezate pause`.
    Pause,
    /// `pezate resume`.
    Resume,
    /// `pezate check`.
    Check,
    /// `pezate list`.
    AllPlans,
    /// `pezate integrity`.
    Integrity,
    /// `pezate audit`.
    Audit,
    /// The Details page (`pezate status`).
    Details,
}

impl Item {
    /// The entry's English text.
    pub fn text(self) -> &'static str {
        match self {
            Item::ReadInFull => READ_IN_FULL,
            Item::Reject => REJECT,
            Item::Second => SECOND,
            Item::Rollback => ROLLBACK,
            Item::Keep => KEEP,
            Item::Planner => PLANNER,
            Item::WriteOut => WRITE_OUT,
            Item::HandOffs => HAND_OFFS,
            Item::Pause => PAUSE,
            Item::Resume => RESUME,
            Item::Check => CHECK,
            Item::AllPlans => ALL_PLANS,
            Item::Integrity => INTEGRITY,
            Item::Audit => AUDIT,
            Item::Details => DETAILS,
        }
    }

    /// The entry's text while a search for updates goes on or not.
    pub fn text_now(self, running: bool) -> &'static str {
        match self {
            Item::Check if running => CHECK_RUNNING,
            i => i.text(),
        }
    }

    /// The entry's description in [`super::words::ABOUT`] and the
    /// command it stands for (`<id>` for the plan's id), for `plan`, and
    /// while a search goes on or not.
    pub fn about(
        self,
        plan: Option<&Chosen>,
        running: bool,
    ) -> (&'static [&'static str], Option<&'static str>) {
        let hand_off = plan.is_some_and(|p| p.hand_off.is_some());
        let (name, command) = match self {
            Item::ReadInFull => ("read_in_full", Some("pezate show <id>")),
            Item::Reject if hand_off => ("reject_hand_off", Some("pezate reject <id>")),
            Item::Reject => ("reject", Some("pezate reject <id>")),
            Item::Second => ("second", Some("pezate approve --dangerous <id>")),
            Item::Rollback => ("rollback", Some("pezate rollback <id>")),
            Item::Keep => ("keep", Some("pezate keep <id>")),
            Item::Planner => ("planner", Some("pezate audit --planner <id>")),
            Item::WriteOut => ("write_out", Some("pezate hand-off <id>")),
            Item::HandOffs => ("hand_offs", Some("pezate status")),
            Item::Pause => ("pause", Some("pezate pause")),
            Item::Resume => ("resume", Some("pezate resume")),
            Item::Check if running => ("check_running", Some("pezate check")),
            Item::Check => ("check", Some("pezate check")),
            Item::AllPlans => ("all_plans", Some("pezate list")),
            Item::Integrity => ("integrity", Some("pezate integrity")),
            Item::Audit => ("audit", Some("pezate audit")),
            Item::Details => ("details", Some("pezate status")),
        };
        let rows = super::words::ABOUT
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(&[][..], |(_, r)| *r);
        (rows, command)
    }

    /// How many rows of its description are shown at least, when not
    /// all fit: the first, and for [`Item::Audit`] the first two (the
    /// second says what the check cannot prove).
    fn about_min(self) -> usize {
        if self == Item::Audit {
            2
        } else {
            1
        }
    }

    fn of_plan(self) -> bool {
        matches!(
            self,
            Item::ReadInFull
                | Item::Reject
                | Item::Second
                | Item::Rollback
                | Item::Keep
                | Item::Planner
                | Item::WriteOut
        )
    }
}

/// The plan the Menu is about: the one chosen in the pane in use, as
/// the last read showed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// Its id.
    pub plan_id: String,
    /// Its state as shown.
    pub state: State,
    /// Its `plan_hash` at that read.
    pub plan_hash: String,
    /// Whether that read says it may be kept as it is
    /// ([`super::signed::keepable`]).
    pub keepable: bool,
    /// Whether a rollback of it was signed on this screen and its answer
    /// was not seen: it is not offered again.
    pub rolled_here: bool,
    /// Whether a rollback of it signed on this screen ended in
    /// `needs_attention`: [`super::signed::ROLLED_HERE_STOP`] is said over
    /// the entry.
    pub stopped_here: bool,
    /// For a stored hand-off, what `status` says of it; `None` for any
    /// other plan. A hand-off has no state among the plans': `state` is
    /// not used.
    pub hand_off: Option<HandOffShown>,
}

/// A stored hand-off as the Menu is about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandOffShown {
    /// What `status` says of it, in the form of `pezate status
    /// <plan_id>`.
    pub lines: Vec<String>,
    /// Whether it is in the state `stored`: only then can it be fetched
    /// and written out (an expired or rejected one is no longer handed
    /// out).
    pub stored: bool,
}

/// The Menu: its plan, its entries and the one chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Menu {
    /// The plan chosen when it was opened (kept by its id across reads).
    pub plan: Option<Chosen>,
    /// The entries offered now.
    pub items: Vec<Item>,
    /// The entry chosen.
    pub at: usize,
}

/// The entries for `plan` and a server whose executor is `paused`
/// (`None` before a good read): with `commands`, those that run a
/// command; without, only `Details` and `All plans`.
pub fn items(plan: Option<&Chosen>, paused: Option<bool>, commands: bool) -> Vec<Item> {
    items_with(plan, paused, commands, false)
}

/// [`items`], with [`Item::HandOffs`] when `hand_offs` (the last read
/// lists a stored hand-off) and the commands are offered. For a chosen
/// hand-off, its entries only: `Write it out as files` and `Reject`
/// (while it is `stored`), then the planner's record. The entries of
/// the server begin with `Details`, offered also before a good read and
/// without the commands: it sends nothing.
pub fn items_with(
    plan: Option<&Chosen>,
    paused: Option<bool>,
    commands: bool,
    hand_offs: bool,
) -> Vec<Item> {
    let mut out = Vec::new();
    if let (Some(x), true) = (plan.and_then(|p| p.hand_off.as_ref()), commands) {
        if x.stored {
            out.extend([Item::WriteOut, Item::Reject]);
        }
        out.push(Item::Planner);
    } else if let (Some(p), true) = (plan, commands) {
        if p.state == State::Pending {
            out.extend([Item::ReadInFull, Item::Reject]);
        }
        if p.state == State::AwaitingSecond {
            out.extend([Item::Second, Item::Reject]);
        }
        if super::signed::can_roll_back(p.state) && !p.rolled_here {
            out.push(Item::Rollback);
        }
        if p.keepable && p.state == State::NeedsAttention {
            out.push(Item::Keep);
        }
        out.push(Item::Planner);
    }
    out.push(Item::Details);
    if commands {
        match paused {
            Some(false) => out.push(Item::Pause),
            Some(true) => out.push(Item::Resume),
            None => {}
        }
        out.push(Item::Check);
    }
    out.push(Item::AllPlans);
    if commands && hand_offs {
        out.push(Item::HandOffs);
    }
    if commands {
        out.extend([Item::Integrity, Item::Audit]);
    }
    out
}

impl Menu {
    /// The Menu for `plan`, with `items` offered, the first chosen.
    pub fn new(plan: Option<Chosen>, items: Vec<Item>) -> Menu {
        Menu { plan, items, at: 0 }
    }

    /// The entry chosen.
    pub fn chosen(&self) -> Option<Item> {
        self.items.get(self.at).copied()
    }

    /// New entries after a read: the same entry stays chosen when it
    /// is still offered; otherwise `All plans` (always offered, and it
    /// sends nothing), never another command.
    pub fn refresh(&mut self, plan: Option<Chosen>, items: Vec<Item>) {
        let was = self.chosen();
        self.plan = plan;
        self.items = items;
        let find = |x: Item| self.items.iter().position(|i| *i == x);
        self.at = was
            .and_then(find)
            .or_else(|| find(Item::AllPlans))
            .unwrap_or(0)
            .min(self.items.len().saturating_sub(1));
    }

    /// Move the choice by one (`down`) or back.
    pub fn step(&mut self, down: bool) {
        let last = self.items.len().saturating_sub(1);
        self.at = if down {
            (self.at + 1).min(last)
        } else {
            self.at.saturating_sub(1)
        };
    }

    /// The Menu's lines in `lang`, folded at `width` columns, and the
    /// line of the chosen entry.
    pub fn lines(&self, lang: Lang, width: usize) -> (Vec<Text>, usize) {
        self.lines_with(lang, width, false)
    }

    /// [`Menu::lines`] on a page of `height` rows, while a search for
    /// updates goes on (`running`) or not, with the line of the chosen
    /// entry's command and its description below [`SETUP_LINE`], as
    /// many of its rows as fit (see the module).
    pub fn lines_in(
        &self,
        lang: Lang,
        width: usize,
        height: usize,
        running: bool,
    ) -> (Vec<Text>, usize) {
        let (mut out, chosen) = self.lines_with(lang, width, running);
        let Some(item) = self.chosen() else {
            return (out, chosen);
        };
        let (rows, command) = item.about(self.plan.as_ref(), running);
        let rows: Vec<Vec<Text>> = rows
            .iter()
            .map(|r| Text::own(super::words::t(lang, r)).wrap(width.max(1)))
            .collect();
        let room = height.saturating_sub(out.len());
        for n in [rows.len(), item.about_min().min(rows.len())] {
            let need = 1 + rows[..n].iter().map(Vec::len).sum::<usize>();
            if n > 0 && need <= room {
                out.push(Text::own(&about_line(width, command)));
                out.extend(rows[..n].iter().flatten().cloned());
                break;
            }
        }
        (out, chosen)
    }

    fn lines_with(&self, lang: Lang, width: usize, running: bool) -> (Vec<Text>, usize) {
        let mut out = Vec::new();
        let mut chosen = 0;
        let said = |out: &mut Vec<Text>, line: &str| {
            for l in Text::own(line).wrap(width.saturating_sub(2).max(1)) {
                out.push(Text::own(&format!("  {}", l.as_str())));
            }
        };
        let mut entry = |out: &mut Vec<Text>, i: usize, item: Item| {
            let mark = if i == self.at { "> " } else { "  " };
            if i == self.at {
                chosen = out.len();
            }
            let stop = self.plan.as_ref().is_some_and(|p| {
                item == Item::Rollback && p.stopped_here && p.state == State::NeedsAttention
            });
            if stop {
                said(out, super::signed::t(lang, super::signed::ROLLED_HERE_STOP));
                if i == self.at {
                    chosen = out.len();
                }
            }
            for (n, l) in Text::own(&format!("{mark}{}", t(lang, item.text_now(running))))
                .wrap(width.max(3))
                .into_iter()
                .enumerate()
            {
                out.push(if n == 0 {
                    l
                } else {
                    Text::own(&format!("  {}", l.as_str()))
                });
            }
        };
        if let Some(p) = &self.plan {
            let state = match &p.hand_off {
                Some(_) => pezate_ipc::Stage::HandOff.code().to_string(),
                None => st::state_name(p.state),
            };
            out.push(Text::own(&pezate_i18n::subst(
                t(lang, PLAN_HEAD),
                &[("plan_id", &ident(&p.plan_id)), ("state", &ident(&state))],
            )));
            for l in p.hand_off.iter().flat_map(|x| &x.lines) {
                said(&mut out, l);
            }
            for (i, item) in self.items.iter().enumerate() {
                if item.of_plan() {
                    entry(&mut out, i, *item);
                }
            }
            if p.state == State::RollingBack {
                said(&mut out, t(lang, ROLLING_BACK));
            } else if p.rolled_here {
                if let Some(l) = super::signed::rolled_here_line(p.state, lang) {
                    said(&mut out, &l);
                }
            }
        }
        out.push(Text::own(t(lang, SERVER_HEAD)));
        for (i, item) in self.items.iter().enumerate() {
            if !item.of_plan() {
                entry(&mut out, i, *item);
            }
        }
        out.push(Text::own(""));
        out.extend(Text::own(t(lang, SETUP_LINE)).wrap(width.max(1)));
        (out, chosen)
    }
}

/// The line over the description of the chosen entry, `width` columns
/// of `-`, with ` <command> ---` at its right end when there is one and
/// it fits.
pub fn about_line(width: usize, command: Option<&str>) -> String {
    match command {
        Some(c) if pezate_i18n::width(c) + 8 <= width => {
            let tail = format!(" {c} ---");
            format!("{}{tail}", "-".repeat(width - pezate_i18n::width(&tail)))
        }
        _ => "-".repeat(width),
    }
}

/// How a check from the Menu ended ([`check`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// The answer was not a yes: nothing was sent.
    No,
    /// A search for updates went on, since this time, when the yes was
    /// given: nothing was sent.
    Running(i64),
    /// Sent, and the executor started the units.
    Started,
    /// Sent, and refused, or it failed.
    Refused,
}

/// The two lines of a choice of `Look for updates now` while a search
/// goes on since `since` (seconds since 1970, at `now`): that nothing
/// new was started, and where the progress and the result are.
pub fn already_lines(since: i64, now: Option<i64>, lang: Lang) -> Vec<String> {
    let w = |e| super::words::t(lang, e);
    vec![
        pezate_i18n::subst(
            w(super::words::CHECK_ALREADY),
            &[("time", &super::short_time(since, now))],
        ),
        w(super::words::ABOUT_CHECK_3).to_string(),
    ]
}

/// What the line form of a command ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// Back to the panes.
    Back,
    /// A resume refused with `host_blocked`: the lines naming the plans
    /// that hold the host.
    Blocked(Vec<String>),
}

/// Write `text` in line form, each line folded at the width of the
/// line form.
fn write_folded<D: Device>(lent: &mut Lent<D>, text: &str) -> io::Result<()> {
    for line in text.lines() {
        for l in pezate_i18n::wrap(line, pezate_i18n::WRAP_WIDTH, &[]) {
            lent.write_line(&Text::own(&l))?;
        }
    }
    Ok(())
}

/// Pause (see the module): the terminal given back, [`PAUSE_ABOUT`],
/// then [`PAUSE_ASK`]; on a yes, one [`Commands::pause`]. The texts in
/// `lang`.
pub fn pause<D: Device, C: Commands>(
    term: Term<D>,
    cmd: &mut C,
    lang: Lang,
) -> io::Result<(Term<D>, Ended)> {
    let mut lent = term.hand_back()?;
    write_folded(&mut lent, t(lang, PAUSE_ABOUT))?;
    if !lent.confirm(t(lang, PAUSE_ASK)) {
        write_folded(&mut lent, t(lang, NOT_PAUSED))?;
    } else {
        match cmd.pause() {
            Ok(line) => write_folded(&mut lent, done_line(&line, PAUSED, lang))?,
            Err(line) => write_folded(&mut lent, &line)?,
        }
    }
    Ok((super::approve::finish(lent, lang)?, Ended::Back))
}

/// The line of a command that did what was asked: `known` (its line on
/// the command line) in `lang`, or `line` as it came when it is another.
fn done_line<'a>(line: &'a str, known: &'static str, lang: Lang) -> &'a str {
    if line == known {
        t(lang, known)
    } else {
        line
    }
}

/// Check (see the module): the terminal given back, then [`CHECK_ASK`];
/// on a yes, `running` is asked once more (it reads the units again:
/// the start of a search, of the screen or of a timer, in the seconds
/// the question waited) and, when a search goes on, its
/// [`already_lines`] and nothing sent; else one [`Commands::check`] and
/// its lines ([`check_lines`]). Any other answer, [`NOT_STARTED`] and
/// nothing sent. The texts in `lang`.
pub fn check<D: Device, C: Commands>(
    term: Term<D>,
    cmd: &mut C,
    lang: Lang,
    running: &mut dyn FnMut() -> (Option<i64>, Option<i64>),
) -> io::Result<(Term<D>, Checked)> {
    let mut lent = term.hand_back()?;
    let checked = if !lent.confirm(t(lang, CHECK_ASK)) {
        write_folded(&mut lent, t(lang, NOT_STARTED))?;
        Checked::No
    } else if let (Some(since), now) = running() {
        for l in already_lines(since, now, lang) {
            write_folded(&mut lent, &l)?;
        }
        Checked::Running(since)
    } else {
        let result = cmd.check(lang);
        for l in check_lines(&result, lang) {
            write_folded(&mut lent, &l)?;
        }
        if result.is_ok() {
            Checked::Started
        } else {
            Checked::Refused
        }
    };
    Ok((super::approve::finish(lent, lang)?, checked))
}

/// The lines before the question of a resume, from the last `status`
/// answer `s` and the name of the uid that paused: the code the
/// executor paused itself with ([`PAUSED_ITSELF`]), or who paused and
/// since when ([`PAUSED_BY`]); nothing when neither is known.
pub fn paused_lines(s: &ExecStatus, who: Option<&str>, lang: Lang) -> Vec<String> {
    if !s.paused {
        return Vec::new();
    }
    if let Some(code) = st::pause_reason(s) {
        return vec![pezate_i18n::subst(
            t(lang, PAUSED_ITSELF),
            &[("code", &ident(code))],
        )];
    }
    let Some(at) = s.paused_at.as_deref() else {
        return Vec::new();
    };
    let who = match (who, s.paused_by_uid) {
        (Some(n), _) => ident(n),
        (None, Some(uid)) => format!("uid {uid}"),
        (None, None) => "-".to_string(),
    };
    vec![pezate_i18n::subst(
        t(lang, PAUSED_BY),
        &[("who", &who), ("time", &ident(at))],
    )]
}

/// Resume (see the module): the terminal given back, `before` (from
/// [`paused_lines`]), then [`RESUME_ASK`]; on a yes, one
/// [`Commands::resume`]. A refusal with `host_blocked` is
/// [`NOT_RESUMED`] and the plans it names ([`blocked_plans`]), which
/// the screen then lists to be opened.
pub fn resume<D: Device, C: Commands>(
    term: Term<D>,
    cmd: &mut C,
    before: &[String],
    lang: Lang,
) -> io::Result<(Term<D>, Ended)> {
    let mut lent = term.hand_back()?;
    for l in before {
        write_folded(&mut lent, l)?;
    }
    let mut ended = Ended::Back;
    if !lent.confirm(t(lang, RESUME_ASK)) {
        write_folded(&mut lent, t(lang, NOT_RESUMED_ANSWER))?;
    } else {
        match cmd.resume() {
            Ok(line) => write_folded(&mut lent, done_line(&line, RESUMED, lang))?,
            Err(e) => match blocked_plans(&e) {
                Some(parts) => {
                    write_folded(&mut lent, t(lang, NOT_RESUMED))?;
                    for p in &parts {
                        write_folded(&mut lent, &format!("  {p}"))?;
                    }
                    ended = Ended::Blocked(parts);
                }
                None => write_folded(&mut lent, &e)?,
            },
        }
    }
    Ok((super::approve::finish(lent, lang)?, ended))
}

/// The plans a refusal of `resume` with `host_blocked` names, one entry
/// each as the executor's detail lists them (`<plan_id> <state>
/// <reason>`, with `(class X)` for a plan needing attention), `and N
/// more` last when there are more; `None` for any other error. The line
/// was escaped when it was made (`refusal::refusal_line`).
pub fn blocked_plans(e: &str) -> Option<Vec<String>> {
    let code = pezate_exec::HOST_BLOCKED;
    let rest = e.strip_prefix(&format!("executor refused: {code} ("))?;
    let rest = rest.strip_suffix(')').unwrap_or(rest);
    let list = rest.split_once("remain: ").map_or(rest, |(_, l)| l);
    Some(
        list.split("; ")
            .filter(|p| !p.trim().is_empty())
            .map(|p| ident(p.trim()))
            .collect(),
    )
}

/// The lines of the result of `check`: [`STARTED`], where the progress
/// and the result are and that the screen may be used or closed
/// ([`super::words::CHECK_STARTED_MORE`]), then the waiting line of
/// `pezate check` (not its lines per unit, which point to `pezate
/// status`); for `check_rate_limited`, [`RATE_LIMITED`] and the refusal
/// line; any other refusal as `pezate check` says it. An answer of the
/// executor that a unit still runs after its start (`check_running` in
/// the audit log) is a start: the units were started.
pub fn check_lines(result: &Result<String, String>, lang: Lang) -> Vec<String> {
    let mut out = Vec::new();
    match result {
        Ok(_) => {
            out.push(t(lang, STARTED).to_string());
            out.push(super::words::t(lang, super::words::CHECK_STARTED_MORE).to_string());
            out.push(
                pezate_i18n::tr_en(lang, crate::check_now::KEYED, pezate_ipc::check::CHECK_WAIT)
                    .to_string(),
            );
        }
        Err(e) => {
            let limited = format!(
                "executor refused: {} (",
                pezate_ipc::check::CHECK_RATE_LIMITED
            );
            if e.starts_with(&limited) {
                out.push(t(lang, RATE_LIMITED).to_string());
            }
            out.extend(e.lines().map(str::to_string));
        }
    }
    out
}

/// The label of an exit status of `pezate audit` (with or without
/// `--planner`): 0 `OK`, 3 `WARN` (incomplete), 2 `STOP` (broken), and
/// `STOP` for any other.
pub fn audit_label(code: u8) -> &'static str {
    match code {
        0 => "OK",
        3 => "WARN incomplete",
        2 => "STOP broken",
        _ => "STOP",
    }
}

/// The lines of the planner's record of `plan_id`: its label and the
/// text of `pezate audit --planner`; without root, [`PLANNER_ROOT`] and
/// the line to type.
pub fn planner_lines(plan_id: &str, got: Option<(String, u8)>, lang: Lang) -> Vec<String> {
    match got {
        Some((text, code)) => {
            let mut out = vec![audit_label(code).to_string()];
            out.extend(text.lines().map(str::to_string));
            out
        }
        None => vec![
            t(lang, PLANNER_ROOT).to_string(),
            format!("    sudo pezate audit --planner {}", ident(plan_id)),
        ],
    }
}

/// The states All plans can be narrowed to, in the order `f` goes
/// through them (those of `pezate list --state`).
pub fn filters() -> Vec<State> {
    crate::list::STATE_NAMES
        .iter()
        .filter_map(|n| crate::list::parse_state(n).ok())
        .collect()
}

/// The state after `now` in the order of [`filters`], then none.
pub fn next_filter(now: Option<State>) -> Option<State> {
    let all = filters();
    match now {
        None => all.first().copied(),
        Some(s) => all
            .iter()
            .position(|x| *x == s)
            .and_then(|i| all.get(i + 1).copied()),
    }
}

/// All plans: the title, the lines (the first says the state shown,
/// then the text `pezate list` prints for `plans`, or `pezate list
/// --state <filter>`), and for each line the plan it is about, when it
/// is the line of a plan.
pub fn all_plans(
    plans: &[PlanStatus],
    filter: Option<State>,
    now: Option<i64>,
    lang: Lang,
) -> (String, Vec<String>, Vec<Option<String>>) {
    let text = match filter {
        None => crate::list::human_default_at(plans, now),
        Some(s) => crate::list::human_at(&crate::list::select(plans.to_vec(), s, now), now),
    };
    let first = match filter {
        None => t(lang, FILTER_ALL).to_string(),
        Some(s) => pezate_i18n::subst(
            t(lang, FILTER_ONE),
            &[("state", &ident(&st::state_name(s)))],
        ),
    };
    let mut lines = vec![first];
    let mut picks = vec![None];
    for l in text.lines() {
        let id = l.split(' ').next().and_then(|w| {
            plans
                .iter()
                .find(|p| !w.is_empty() && ident(&p.plan_id) == w)
                .map(|p| p.plan_id.clone())
        });
        lines.push(l.to_string());
        picks.push(id);
    }
    let n = picks.iter().flatten().count();
    let title = pezate_i18n::subst(t(lang, T_ALL_PLANS), &[("n", &n.to_string())]);
    (title, lines, picks)
}

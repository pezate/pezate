// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The approval and rejection of a plan from `pezate dashboard`.
//!
//! The drawing part is here; the deciding part is the [`Decider`] the
//! `pezate` command gives, which calls the same functions as `pezate
//! approve` and `pezate reject`: this module chooses no key, makes no
//! record, signs nothing and builds no request.
//!
//! # Approve (stage 1)
//!
//! 1. [`Decider::prepare`]: the key is chosen and checked, the executor
//!    is asked to `show` the plan once, the answer is checked and the
//!    screen of `pezate approve` is made from it. A refusal is shown as
//!    the command line says it, and nothing is drawn of the plan.
//! 2. The screen, split into the rows of one [`Review`] ([`review_of`]),
//!    is paged by [`pezate_review_read::Reader`], nothing cut. The key
//!    `a` goes on only after the window holding the last line was drawn;
//!    before that it does nothing and the line under the window says to
//!    read to the end. Enter does nothing. `q`, Esc, Ctrl+C, Ctrl+Z and
//!    Ctrl+\ go back and drop the record; `x` goes to the rejection.
//!    A change of the size makes the screen again from the same record
//!    (no request) and the end has to be shown again. While it is read,
//!    one `status` is read every interval ([`Decider::listed_plans`]):
//!    the text stays as it is, and the line over the keys says when the
//!    plan changed (then `a` asks to open it again) or a new plan is
//!    listed.
//! 3. After `a`: more than [`OPEN_FOR`] since the record was received,
//!    or [`Decider::still_pending`] (one `status`) finding the plan no
//!    longer waiting under the same hash, and the plan has to be opened
//!    again: nothing is asked, signed or sent.
//! 4. The terminal is given back ([`pezate_term::Term::hand_back`]: the
//!    alternate screen left, the modes of before, the key reader and its
//!    bytes gone). From here until it is taken back, this module reads
//!    nothing but the answer line of [`pezate_term::Lent::confirm`], on
//!    the terminal's own descriptor after dropping what was typed
//!    before: the lines to confirm on ([`Decider::confirm_lines`]), the
//!    checks of `pezate approve` before its question
//!    ([`Decider::can_ask`]), then `Approve this procedure? [y/N]`.
//! 5. Only a yes makes a [`Confirm`]; its check value is the one of the
//!    review that was drawn; [`OPEN_FOR`] is checked again, as the
//!    answer may have taken long; and [`Decider::sign_send`] compares it with
//!    the record it signs before ssh-keygen is started (ssh-keygen asks
//!    for the passphrase on the terminal; pezate never reads it). The
//!    record is given by value: it is signed once at most.
//! 6. The result line, `Press Enter to go back.`, one line read and
//!    dropped, then the full screen again, input typed meanwhile
//!    dropped.
//!
//! # Reject
//!
//! `x` in an open plan or while paging, or `Reject` in the Menu (also
//! for a plan that waits for its second approval): one `status`
//! ([`Decider::still_listed`]: still waiting for an approval, under the plan_hash it was
//! opened with; once the banner says the plan changed, no request and
//! the plan has to be opened again), the terminal given back, the plan id and
//! the question for the reason (one line, [`pezate_ipc::MAX_FIELD`]
//! bytes at most, not empty, nothing unsafe on a terminal), `Reject this
//! plan? [y/N]`, then [`Decider::reject`], which sends what `pezate
//! reject --reason` sends. The reason typed is not shown again; the
//! executor keeps only its SHA-256 (`reason_hash`), and [`REASON_ASK`]
//! says so.
//!
//! `Reject` in the Menu of a stored hand-off ([`reject_hand_off`]) is the
//! same way and the same request. Only the check differs: the latest
//! `status` must list the same plan_id among its hand-offs as `stored`
//! ([`super::write_out::Writer::hand_off_state`]), before the terminal
//! is given back and again right after the yes; otherwise nothing is
//! sent ([`HAND_OFF_NOT_WAITING`], or the line of a plan no longer
//! listed). [`HAND_OFF_REJECT_NOTE`] comes before the reason.
//!
//! Nothing is written to a file, and nothing of the record is kept after
//! the flow ends.
//!
//! The texts of [`KEYED`] are shown in the display language given to
//! [`approve`] and [`reject`]; the screen of the plan, the question and
//! the lines of `pezate approve` and `pezate reject` are theirs.

use std::io;
use std::time::{Duration, Instant};

use pezate_i18n::Lang;
use pezate_render::ai::AI_LINE_PREFIX;
use pezate_review::{CheckValue, Confirm, QuestionKind, Review, Row};
use pezate_review_read::Reader;
use pezate_term::{Device, Event, Key, Lent, Term, Text, Typed, MIN_SIZE};

/// How long after the record was received a person may go on to the
/// question; after that, the plan has to be opened again.
pub const OPEN_FOR: Duration = Duration::from_secs(15 * 60);

/// The line under the window until its last line was shown.
pub const READ_TO_END: &str = "Read to the end to approve. Line {n} of {m}";
/// The line under the window once its last line was shown.
pub const KEYS_READ: &str = "a Approve  x Reject  q Back";
/// The plan is no longer waiting for approval under the same hash.
pub const CHANGED: &str = "This plan changed while you were reading it. Open it again to approve.";
/// [`OPEN_FOR`] passed.
pub const TOO_OLD: &str =
    "You opened this plan more than 15 minutes ago. Open it again to approve.";
/// The last line in line form, before the full screen comes back.
pub const BACK: &str = "Press Enter to go back to the dashboard.";
/// The screen cannot be shown whole here.
pub const TOO_LONG: &str = "This plan is too long to show here. Read it with pezate show {plan} and approve it with pezate approve {plan}.";
/// The question of an approval: the one of `pezate approve`.
pub const APPROVE_ASK: &str = "Approve this procedure?";
/// The answer was not yes: the words of `pezate approve`.
pub const NOT_APPROVED: &str = "not approved";
/// The question for the reason of a rejection.
/// Only its SHA-256 (`reason_hash`) goes to the audit log; the text is
/// not kept anywhere.
pub const REASON_ASK: &str = "Why are you rejecting this plan? Only a hash of this text goes to the audit log; the text itself is not kept. (up to {max} bytes):";
/// The question of a rejection.
pub const REJECT_ASK: &str = "Reject this plan?";
/// The answer to the rejection was not yes.
pub const NOT_REJECTED: &str = "not rejected";
/// The rejection was sent: the words of `pezate reject`.
pub const REJECTED: &str = "Rejected.";
/// An empty reason.
pub const REASON_EMPTY: &str = "A reason is needed to reject a plan.";
/// A reason over [`pezate_ipc::MAX_FIELD`] bytes.
pub const REASON_LONG: &str = "The reason is longer than {max} bytes.";
/// A reason with a character that is not safe on a terminal: the code
/// the executor refuses such a field with.
pub const REASON_BAD: &str = "refusing to continue: bad_field";
/// The line of a plan, in line form, before the questions.
pub const PLAN_LINE: &str = "Plan: {plan}";
/// The banner while the plan is read: a plan was listed that was not
/// when it was opened.
pub const NEW_PLAN: &str = "A new plan was listed while you were reading. Go back to see it.";
/// The key line of an open plan that waits for its first approval.
pub const KEYS_OPEN: &str = "a Read to approve  x Reject  q Back  ? Help";
/// The result of a first approval that the plan now needs a second
/// one for: not a line to type, as the second approval is in the Menu.
pub const NEEDS_SECOND: &str =
    "This plan needs a second approval. Go back, press m, and choose Second approval.";
/// Before the reason of the rejection of a stored hand-off: what the
/// rejection does not undo.
pub const HAND_OFF_REJECT_NOTE: &str =
    "After this, pezate no longer writes this plan out. Files already written stay where they are.";
/// A hand-off the latest `status` lists, but no longer as `stored`:
/// nothing is sent.
pub const HAND_OFF_NOT_WAITING: &str =
    "This plan is no longer waiting for you (now {state}). Nothing was sent.";
/// The event of an approval sent from this screen.
pub const EV_APPROVED: &str = "approved on this screen";
/// The event of a rejection sent from this screen.
pub const EV_REJECTED: &str = "rejected on this screen";

/// The key and English text of the fixed lines of this module that the
/// tables of `pezate-i18n` carry (under `dash.`). The approval and the
/// rejection show them in the display language they are given, and so
/// do the key line of an open plan and the events. The line of the plan
/// ([`PLAN_LINE`]) and the executor's code ([`REASON_BAD`]) stay English.
pub const KEYED: &[(&str, &str)] = &[
    ("dash.read_to_end", READ_TO_END),
    ("dash.keys_read", KEYS_READ),
    ("dash.changed", CHANGED),
    ("dash.too_old", TOO_OLD),
    ("dash.back", BACK),
    ("dash.approve_ask", APPROVE_ASK),
    ("dash.too_long", TOO_LONG),
    ("dash.reason_ask", REASON_ASK),
    ("dash.reject_ask", REJECT_ASK),
    ("dash.not_rejected", NOT_REJECTED),
    ("dash.reason_empty", REASON_EMPTY),
    ("dash.reason_long", REASON_LONG),
    ("dash.new_plan", NEW_PLAN),
    ("dash.keys_open", KEYS_OPEN),
    ("dash.ev_approved", EV_APPROVED),
    ("dash.ev_rejected", EV_REJECTED),
    ("dash.not_approved", NOT_APPROVED),
    ("dash.rejected_done", REJECTED),
    ("dash.needs_second", NEEDS_SECOND),
    ("dash.hand_off_reject_note", HAND_OFF_REJECT_NOTE),
    ("dash.hand_off_not_waiting", HAND_OFF_NOT_WAITING),
];

/// The ASCII words each translation of [`KEYED`] keeps as they are.
pub const VERBATIM: &[&str] = &["pezate show", "pezate approve"];

/// A plan as one `status` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its id.
    pub plan_id: String,
    /// Its `plan_hash`.
    pub plan_hash: String,
    /// Whether it waits for its first approval.
    pub pending: bool,
}

/// Why a plan has to be opened again instead of going on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reopen {
    /// It no longer waits for its first approval, its hash changed, or it
    /// is no longer listed.
    Changed,
    /// [`OPEN_FOR`] passed since the record was received.
    TooOld,
    /// The executor could not be asked: its error line.
    Failed(String),
}

/// The deciding part: the functions of `pezate approve` and `pezate
/// reject`. The `pezate` command gives the real one.
pub trait Decider {
    /// What [`Decider::prepare`] made ready: the key and the checked
    /// record of one `show` answer. Used for one signature at most.
    type Prepared;

    /// Choose and check the key, ask for `show` once, check the answer,
    /// and make the screen of `pezate approve` with the text written by
    /// the AI model folded at `width`. A refusal is the text `pezate
    /// approve` prints for it.
    fn prepare(&mut self, plan_id: &str, width: usize) -> Result<Self::Prepared, String>;

    /// The screen of `p`, made when it was prepared.
    fn screen<'p>(&self, p: &'p Self::Prepared) -> &'p str;

    /// The screen of `p` made again from the same record, at `width`. No
    /// request is sent.
    fn screen_at(&mut self, p: &Self::Prepared, width: usize) -> String;

    /// The check value of the record of `p`.
    fn check_value(&self, p: &Self::Prepared) -> Result<CheckValue, String>;

    /// Right before the question: whether the plan of `p` still waits for
    /// its first approval under the same hash, from one `status`; its
    /// summary as that answer lists it (for the lines to confirm on).
    fn still_pending(&mut self, p: &Self::Prepared) -> Result<Option<String>, Reopen>;

    /// Before a rejection: whether the plan still waits for its first or
    /// its second approval under `plan_hash`, from one `status`.
    fn still_listed(&mut self, plan_id: &str, plan_hash: &str) -> Result<(), Reopen>;

    /// While the plan is read: the plans one `status` lists, for the
    /// banner. No other request.
    fn listed_plans(&mut self) -> Result<Vec<Listed>, String>;

    /// Whether [`OPEN_FOR`] passed since the record of `p` was received,
    /// by the clocks of the deciding part (no request).
    fn too_old(&self, p: &Self::Prepared) -> bool;

    /// The lines to confirm on (`screen::confirm_lines`), `summary` being
    /// the plan's summary as the `status` of [`Decider::still_pending`]
    /// lists it.
    fn confirm_lines(&self, p: &Self::Prepared, summary: Option<&str>) -> Result<String, String>;

    /// The checks `pezate approve` makes before its question: standard
    /// input and output are a terminal, and the terminal ssh-keygen asks
    /// on can be opened.
    fn can_ask(&mut self) -> Result<(), String>;

    /// Sign the record of `p` and send the approval, when `drawn` is the
    /// check value of that record; the lines that say the result.
    fn sign_send(&mut self, p: Self::Prepared, drawn: &CheckValue) -> Result<String, String>;

    /// Send the rejection of `plan_id` with `reason`.
    fn reject(&mut self, plan_id: &str, reason: String) -> Result<(), String>;
}

/// The dashboard without approvals: there is no value of this type.
#[derive(Debug)]
pub enum ReadOnly {}

impl Decider for ReadOnly {
    type Prepared = std::convert::Infallible;

    fn prepare(&mut self, _: &str, _: usize) -> Result<Self::Prepared, String> {
        match *self {}
    }
    fn screen<'p>(&self, p: &'p Self::Prepared) -> &'p str {
        match *p {}
    }
    fn screen_at(&mut self, p: &Self::Prepared, _: usize) -> String {
        match *p {}
    }
    fn check_value(&self, p: &Self::Prepared) -> Result<CheckValue, String> {
        match *p {}
    }
    fn still_pending(&mut self, p: &Self::Prepared) -> Result<Option<String>, Reopen> {
        match *p {}
    }
    fn still_listed(&mut self, _: &str, _: &str) -> Result<(), Reopen> {
        match *self {}
    }
    fn listed_plans(&mut self) -> Result<Vec<Listed>, String> {
        match *self {}
    }
    fn too_old(&self, p: &Self::Prepared) -> bool {
        match *p {}
    }
    fn confirm_lines(&self, p: &Self::Prepared, _: Option<&str>) -> Result<String, String> {
        match *p {}
    }
    fn can_ask(&mut self) -> Result<(), String> {
        match *self {}
    }
    fn sign_send(&mut self, p: Self::Prepared, _: &CheckValue) -> Result<String, String> {
        match p {}
    }
    fn reject(&mut self, _: &str, _: String) -> Result<(), String> {
        match *self {}
    }
}

/// How a flow ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Back to the list: nothing was sent.
    Back,
    /// Nothing was sent; these lines say why, on a page of their own.
    Notice(Vec<String>),
    /// The line form was used; `event` for Recent events when something
    /// was sent.
    Done {
        /// What was sent, or `None`.
        event: Option<&'static str>,
    },
}

/// The rows of `screen` (the screen of `pezate approve`, whose last line
/// is `plan_hash <hash> approval_id <id>`) for the check value `check`:
/// a line that starts with [`AI_LINE_PREFIX`] is a row of text written by
/// the AI model, without the prefix (the reader puts it back on every
/// line it draws); the last line is a row of values, and must be the
/// line of `check`; every other line is a finished line of pezate's own
/// screen. `None` when the last line is not that of `check`, or the rows
/// are refused (too many, too long, a character not safe on a terminal).
pub fn review_of(screen: &str, check: CheckValue) -> Option<Review> {
    let (plan_hash, approval_id) = check.approval_ids()?;
    let last = format!(
        "{} {plan_hash} {} {approval_id}",
        pezate_render::heading::PLAN_HASH,
        pezate_render::heading::APPROVAL_ID
    );
    let mut lines: Vec<&str> = screen.lines().collect();
    if lines.pop() != Some(last.as_str()) {
        return None;
    }
    let mut rows = Vec::with_capacity(lines.len() + 1);
    for line in lines {
        let row = match line.strip_prefix(AI_LINE_PREFIX) {
            Some(ai) => Row::ai(ai),
            None => Row::shown(line),
        };
        rows.push(row.ok()?);
    }
    let template = format!(
        "{} {{plan_hash}} {} {{approval_id}}",
        pezate_render::heading::PLAN_HASH,
        pezate_render::heading::APPROVAL_ID
    );
    rows.push(
        Row::value(
            &template,
            &[("plan_hash", plan_hash), ("approval_id", approval_id)],
        )
        .ok()?,
    );
    Review::new(QuestionKind::ApproveStage1, check, rows).ok()
}

/// The columns a character of a laid-out line may take, counted on the
/// safe side as the reader counts them.
fn safe_cols(text: &str) -> usize {
    text.chars()
        .map(|c| if (' '..='~').contains(&c) { 1 } else { 2 })
        .sum()
}

/// The width the lines of a review are laid out at on a screen of `cols`
/// columns: the page's inner width, at most the widest the reader lays
/// out.
pub fn text_width(cols: u16) -> usize {
    usize::from(cols)
        .saturating_sub(4)
        .min(*pezate_render::ai::FRAME_WIDTH_RANGE.end())
}

/// The rows of a page on a screen of `cols` x `rows`: a border with
/// `title`, `lines` in `| ... |`, a border, the line of `banner` (empty
/// when there is none), then `bottom`.
fn page(
    cols: usize,
    rows: usize,
    title: &str,
    lines: &[String],
    banner: Option<&str>,
    bottom: &str,
) -> Vec<Text> {
    let w = cols - 4;
    let h = rows - 4;
    let head = super::border_part(title, cols - 2);
    let mut out = vec![Text::own(&format!("+{head}+"))];
    for i in 0..h {
        let line = lines.get(i).map_or("", String::as_str);
        let pad = w.saturating_sub(safe_cols(line));
        out.push(Text::own(&format!("| {line}{} |", " ".repeat(pad))));
    }
    out.push(Text::own(&format!("+{}+", "-".repeat(cols - 2))));
    out.push(one_row(banner.unwrap_or(""), cols));
    out.push(one_row(bottom, cols));
    out
}

/// `text` after one space, as one row of at most `cols` columns: the
/// first row of it folded, when it is longer.
fn one_row(text: &str, cols: usize) -> Text {
    let row = Text::own(&format!(" {text}"));
    row.wrap(cols.max(2)).into_iter().next().unwrap_or(row)
}

/// The screen for a terminal smaller than [`MIN_SIZE`].
fn too_small(cols: usize, lang: Lang) -> Vec<Text> {
    Text::own(super::t(lang, super::TOO_SMALL)).wrap(cols.max(2))
}

fn is_back(k: &Key) -> bool {
    matches!(k, Key::Char('q') | Key::Esc | Key::Ctrl('c' | 'z' | '\\'))
}

/// `english` (a text of [`KEYED`]) in `lang`.
pub fn t(lang: Lang, english: &'static str) -> &'static str {
    pezate_i18n::tr_en(lang, KEYED, english)
}

/// What the reads while the plan is open say: the line of the banner.
fn banner_of(
    listed: &[Listed],
    plan_id: &str,
    plan_hash: &str,
    known: &[String],
) -> Option<&'static str> {
    let still = listed
        .iter()
        .any(|l| l.plan_id == plan_id && l.plan_hash == plan_hash && l.pending);
    if !still {
        return Some(CHANGED);
    }
    if listed.iter().any(|l| !known.contains(&l.plan_id)) {
        return Some(NEW_PLAN);
    }
    None
}

/// What the screen around the approval knows and uses: the plans listed
/// when it was opened, how
/// often `status` is read while it is open, the display language, and
/// the clock [`OPEN_FOR`] is measured by.
pub struct Around<'a> {
    /// The ids of the plans listed when the plan was opened.
    pub known: &'a [String],
    /// How often `status` is read while the plan is open.
    pub interval: Duration,
    /// The display language of the texts of this module.
    pub lang: Lang,
    /// The clock [`OPEN_FOR`] and the reads are measured by.
    pub now: &'a mut dyn FnMut() -> Instant,
}

/// Approve `plan_id` (stage 1) on `term`. While it is read, `status` is
/// read every `around.interval` ([`Decider::listed_plans`]): the screen
/// keeps its text, and the line over the keys says when the plan
/// changed or a new plan is listed; once the plan changed, `a` asks to
/// open it again. The terminal is given back and taken again as
/// described in the module; an error means it could not be taken back
/// and the caller ends.
pub fn approve<D: Device, A: Decider>(
    mut term: Term<D>,
    dec: &mut A,
    plan_id: &str,
    around: Around<'_>,
) -> io::Result<(Term<D>, Outcome)> {
    let Around {
        known,
        interval,
        lang,
        now,
    } = around;
    let Some(size) = term.size() else {
        return Ok((term, Outcome::Back));
    };
    let p = match dec.prepare(plan_id, text_width(size.cols)) {
        Ok(p) => p,
        Err(e) => return Ok((term, Outcome::Notice(lines_of(&e)))),
    };
    let opened = now();
    let too_long = || {
        Outcome::Notice(vec![pezate_i18n::subst(
            t(lang, TOO_LONG),
            &[("plan", &pezate_render::ident(plan_id))],
        )])
    };
    let Ok(check) = dec.check_value(&p) else {
        return Ok((term, too_long()));
    };
    let Some(plan_hash) = check.approval_ids().map(|(h, _)| h.to_string()) else {
        return Ok((term, too_long()));
    };
    let title = pezate_i18n::subst(
        super::t(lang, super::T_PLAN),
        &[("plan_id", &pezate_render::ident(plan_id))],
    );
    let mut screen = dec.screen(&p).to_string();
    let mut size = size;
    let mut banner: Option<&'static str> = None;
    let mut next_read = opened + interval;
    'review: loop {
        let Some(review) = review_of(&screen, check.clone()) else {
            return Ok((term, too_long()));
        };
        let (cols, rows) = (usize::from(size.cols), usize::from(size.rows));
        let big = size.cols >= MIN_SIZE.cols && size.rows >= MIN_SIZE.rows;
        let mut reader = Reader::new(&review, text_width(size.cols), rows.saturating_sub(4));
        let mut paint = true;
        loop {
            if paint {
                let was_read = reader.was_read_to_end();
                if big {
                    let (n, m) = reader.position();
                    let bottom = if was_read {
                        t(lang, KEYS_READ).to_string()
                    } else {
                        pezate_i18n::subst(
                            t(lang, READ_TO_END),
                            &[("n", &n.to_string()), ("m", &m.to_string())],
                        )
                    };
                    let lines: Vec<String> = reader
                        .window()
                        .iter()
                        .map(|l| l.text().to_string())
                        .collect();
                    let shown = banner.map(|b| t(lang, b));
                    term.paint(&page(cols, rows, &title, &lines, shown, &bottom), None)?;
                    reader.drawn();
                    if !was_read && reader.was_read_to_end() {
                        // The end is on the screen now: nothing typed or
                        // pasted before it answers it; then the same
                        // window again, with the keys under it.
                        term.discard_input()?;
                        continue;
                    }
                } else {
                    term.paint(&too_small(cols, lang), None)?;
                }
            }
            paint = true;
            let at = now();
            if at >= next_read {
                // Reads only: the text of the screen stays as it is.
                if let Ok(listed) = dec.listed_plans() {
                    if banner != Some(CHANGED) {
                        banner = banner_of(&listed, plan_id, &plan_hash, known);
                    }
                }
                next_read = now() + interval;
                continue;
            }
            let k = match term.next_event(Some(next_read - at))? {
                Event::Key(k) => k,
                Event::Resize(s) => {
                    size = s;
                    if s.cols >= MIN_SIZE.cols && s.rows >= MIN_SIZE.rows {
                        // From the same record, no request: the end has
                        // to be shown again.
                        screen = dec.screen_at(&p, text_width(s.cols));
                    }
                    continue 'review;
                }
                Event::Closed => return Ok((term, Outcome::Back)),
                Event::Paste(_) | Event::Timeout => {
                    paint = false;
                    continue;
                }
            };
            if is_back(&k) {
                return Ok((term, Outcome::Back));
            }
            if !big {
                continue;
            }
            match k {
                Key::Up | Key::Char('k') => reader.line_up(),
                Key::Down | Key::Char('j') => reader.line_down(),
                Key::PageUp => reader.page_up(),
                Key::PageDown | Key::Char(' ') => reader.page_down(),
                Key::Home | Key::Char('g') => reader.home(),
                Key::End | Key::Char('G') => reader.end(),
                Key::Char('x') => {
                    drop(p);
                    if banner == Some(CHANGED) {
                        return Ok((term, reopen(Reopen::Changed, lang)));
                    }
                    return reject(term, dec, plan_id, &plan_hash, lang);
                }
                Key::Char('a') => {
                    // Only once the end was shown; before, nothing.
                    let Some(read) = reader.read_to_end() else {
                        continue;
                    };
                    if banner == Some(CHANGED) {
                        return Ok((term, reopen(Reopen::Changed, lang)));
                    }
                    drop(reader);
                    let asked = Asked { opened, lang, now };
                    return confirm_and_sign(term, dec, p, &review, read, asked);
                }
                _ => {}
            }
        }
    }
}

/// Split `text` into its lines.
fn lines_of(text: &str) -> Vec<String> {
    text.lines().map(str::to_string).collect()
}

/// Write each line of `text` in line form.
fn write_lines<D: Device>(lent: &mut Lent<D>, text: &str) -> io::Result<()> {
    for line in text.lines() {
        lent.write_line(&Text::own(line))?;
    }
    Ok(())
}

/// The end of the line form: [`BACK`], one line read and dropped, the
/// full screen again.
pub(super) fn finish<D: Device>(mut lent: Lent<D>, lang: Lang) -> io::Result<Term<D>> {
    lent.write_line(&Text::own(t(lang, BACK)))?;
    // What the line holds is ignored; at the end of input the full
    // screen comes back and its reader sees the end.
    let _ = lent.wait_enter();
    lent.take_back()
}

/// What the question of an approval uses besides the record.
struct Asked<'a> {
    opened: Instant,
    lang: Lang,
    now: &'a mut dyn FnMut() -> Instant,
}

impl Asked<'_> {
    /// Whether [`OPEN_FOR`] passed since the record was received.
    fn too_old<A: Decider>(&mut self, dec: &A, p: &A::Prepared) -> bool {
        (self.now)().saturating_duration_since(self.opened) >= OPEN_FOR || dec.too_old(p)
    }
}

fn confirm_and_sign<D: Device, A: Decider>(
    term: Term<D>,
    dec: &mut A,
    p: A::Prepared,
    review: &Review,
    read: pezate_review::ReadToEnd,
    mut asked: Asked<'_>,
) -> io::Result<(Term<D>, Outcome)> {
    let lang = asked.lang;
    if asked.too_old(dec, &p) {
        return Ok((term, reopen(Reopen::TooOld, lang)));
    }
    // The summary of the same answer that found the plan pending under
    // the same hash: not one read before.
    let summary = match dec.still_pending(&p) {
        Ok(s) => s,
        Err(r) => return Ok((term, reopen(r, lang))),
    };
    let lines = match dec.confirm_lines(&p, summary.as_deref()) {
        Ok(l) => l,
        Err(e) => return Ok((term, Outcome::Notice(lines_of(&e)))),
    };
    // From here the terminal is in line form: no key reader exists.
    let mut lent = term.hand_back()?;
    write_lines(&mut lent, &lines)?;
    let mut event = None;
    match dec.can_ask() {
        Err(e) => write_lines(&mut lent, &e)?,
        Ok(()) => {
            let yes = lent.confirm(t(lang, APPROVE_ASK));
            match Confirm::new(review, read, yes) {
                // The time the answer took counts too: past the limit,
                // nothing is signed.
                Ok(_) if asked.too_old(dec, &p) => write_lines(&mut lent, t(lang, TOO_OLD))?,
                Ok(c) if c.question() == QuestionKind::ApproveStage1 => {
                    match dec.sign_send(p, c.check()) {
                        Ok(report) => {
                            write_lines(&mut lent, &report_in(&report, lang))?;
                            event = Some(EV_APPROVED);
                        }
                        Err(e) => write_lines(&mut lent, &e)?,
                    }
                }
                _ => write_lines(&mut lent, t(lang, NOT_APPROVED))?,
            }
        }
    }
    Ok((finish(lent, lang)?, Outcome::Done { event }))
}

/// The result lines of [`Decider::sign_send`] with [`NEEDS_SECOND`] in
/// `lang`; the other lines are those of `pezate approve`, as they are.
fn report_in(report: &str, lang: Lang) -> String {
    let mut out = String::new();
    for l in report.lines() {
        out.push_str(if l == NEEDS_SECOND {
            t(lang, NEEDS_SECOND)
        } else {
            l
        });
        out.push('\n');
    }
    out
}

fn reopen(r: Reopen, lang: Lang) -> Outcome {
    Outcome::Notice(match r {
        Reopen::Changed => vec![t(lang, CHANGED).to_string()],
        Reopen::TooOld => vec![t(lang, TOO_OLD).to_string()],
        Reopen::Failed(e) => {
            let mut l = lines_of(&e);
            l.push(t(lang, CHANGED).to_string());
            l
        }
    })
}

/// Why `reason` may not be sent, in `lang`, or `None`: it is empty
/// (white space only), over [`pezate_ipc::MAX_FIELD`] bytes, or holds a
/// character that is not safe on a terminal (the rules of the executor's
/// text fields).
pub fn reason_refusal(reason: &str, lang: Lang) -> Option<String> {
    if reason.trim().is_empty() {
        return Some(t(lang, REASON_EMPTY).to_string());
    }
    if reason.len() > pezate_ipc::MAX_FIELD {
        return Some(max_filled(t(lang, REASON_LONG)));
    }
    if reason.chars().any(pezate_render::is_unsafe) {
        return Some(REASON_BAD.to_string());
    }
    None
}

fn max_filled(template: &str) -> String {
    pezate_i18n::subst(template, &[("max", &pezate_ipc::MAX_FIELD.to_string())])
}

/// Reject `plan_id`, opened under `plan_hash`, on `term` (see the
/// module), the texts in `lang`.
pub fn reject<D: Device, A: Decider>(
    term: Term<D>,
    dec: &mut A,
    plan_id: &str,
    plan_hash: &str,
    lang: Lang,
) -> io::Result<(Term<D>, Outcome)> {
    if let Err(r) = dec.still_listed(plan_id, plan_hash) {
        return Ok((term, reopen(r, lang)));
    }
    let lent = term.hand_back()?;
    reject_in_line(lent, dec, plan_id, lang, &[], |_| Ok(()))
}

/// Whether the latest `status` lists the hand-off `plan_id` as `stored`:
/// `Err` with the lines that say why not (nothing is sent then).
fn hand_off_stored<W: super::write_out::Writer>(
    w: &mut W,
    plan_id: &str,
    lang: Lang,
) -> Result<(), Vec<String>> {
    use pezate_ipc::hand_off::HandOffState;
    match w.hand_off_state(plan_id) {
        Err(e) => Err(lines_of(&e)),
        Ok(None) => Err(vec![super::t(lang, super::OPEN_GONE).to_string()]),
        Ok(Some(HandOffState::Stored)) => Ok(()),
        Ok(Some(other)) => Err(vec![pezate_i18n::subst(
            t(lang, HAND_OFF_NOT_WAITING),
            &[("state", other.code())],
        )]),
    }
}

/// Reject the stored hand-off `plan_id` on `term`, the texts in `lang`:
/// the way of [`reject`] and its request ([`Decider::reject`], what
/// `pezate reject --reason` sends), but checked against the hand-offs of
/// the latest `status` instead of its plans, once before the terminal is
/// given back and once more right after the yes. A hand-off that is no
/// longer `stored` (or no longer listed) is not sent.
pub fn reject_hand_off<D: Device, A: Decider + super::write_out::Writer>(
    term: Term<D>,
    dec: &mut A,
    plan_id: &str,
    lang: Lang,
) -> io::Result<(Term<D>, Outcome)> {
    if let Err(lines) = hand_off_stored(dec, plan_id, lang) {
        return Ok((term, Outcome::Notice(lines)));
    }
    let lent = term.hand_back()?;
    let note = pezate_i18n::wrap(t(lang, HAND_OFF_REJECT_NOTE), pezate_i18n::WRAP_WIDTH, &[]);
    reject_in_line(lent, dec, plan_id, lang, &note, |d| {
        hand_off_stored(d, plan_id, lang).map_err(|l| l.join("\n"))
    })
}

/// The reject of [`reject`] in line form on `lent`: the plan line, the
/// lines of `before`, the reason, `Reject this plan? [y/N]`, then, on a
/// yes and when `recheck` passes, [`Decider::reject`]. A refusal of
/// `recheck` is written and nothing is sent.
fn reject_in_line<D: Device, A: Decider>(
    mut lent: Lent<D>,
    dec: &mut A,
    plan_id: &str,
    lang: Lang,
    before: &[String],
    recheck: impl FnOnce(&mut A) -> Result<(), String>,
) -> io::Result<(Term<D>, Outcome)> {
    let plan = pezate_i18n::subst(PLAN_LINE, &[("plan", &pezate_render::ident(plan_id))]);
    lent.write_line(&Text::own(&plan))?;
    for l in before {
        lent.write_line(&Text::own(l))?;
    }
    let mut event = None;
    let ask = Text::own(&max_filled(t(lang, REASON_ASK)));
    match lent.ask_text(&ask, pezate_ipc::MAX_FIELD) {
        Typed::Gone => write_lines(&mut lent, t(lang, NOT_REJECTED))?,
        Typed::TooLong => write_lines(&mut lent, &max_filled(t(lang, REASON_LONG)))?,
        Typed::Line(reason) => {
            let reason = reason.strip_suffix('\r').unwrap_or(&reason).to_string();
            match reason_refusal(&reason, lang) {
                Some(why) => write_lines(&mut lent, &why)?,
                None if !lent.confirm(t(lang, REJECT_ASK)) => {
                    write_lines(&mut lent, t(lang, NOT_REJECTED))?
                }
                None => match recheck(dec).and_then(|()| dec.reject(plan_id, reason)) {
                    Ok(()) => {
                        write_lines(&mut lent, t(lang, REJECTED))?;
                        event = Some(EV_REJECTED);
                    }
                    Err(e) => write_lines(&mut lent, &e)?,
                },
            }
        }
    }
    Ok((finish(lent, lang)?, Outcome::Done { event }))
}

#[cfg(test)]
#[path = "dashboard_approve_tests.rs"]
mod tests;

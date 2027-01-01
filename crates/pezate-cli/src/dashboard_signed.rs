// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The manual rollback and the keep of a plan from the Menu of `pezate
//! dashboard`.
//!
//! The drawing part is here; the deciding part is the [`Signer`] the
//! `pezate` command gives, which calls the same functions as `pezate
//! rollback` and `pezate keep`: this module chooses no key, makes no
//! record, signs nothing and builds no request.
//!
//! # The way of both
//!
//! 1. Only from the Menu (`Roll back this plan`, `Keep it as it is`): no
//!    single key starts either. A keep first asks for the person's
//!    reason, one of the two fixed ones ([`REASONS`]; no free text), the
//!    first position being `Go back`.
//! 2. [`Signer::rollback_prepare`] or [`Signer::keep_prepare`]: the
//!    default approval key is chosen and checked, the executor is asked
//!    once (`show_rollback` or `show_keep`), and the answer is checked. A
//!    refusal is shown as the command line says it; a keep refused with
//!    `keep_awaits_second` also gets [`KEEP_OTHER_REASON`].
//! 3. The screen is read to the end as an approval is
//!    ([`pezate_review_read::Reader`]; `a` goes on only after the last
//!    line was drawn, and what was typed before it is dropped). A
//!    rollback's screen starts with the fixed warnings of `pezate
//!    rollback` and [`ROLLBACK_TAKES`]; a keep's ends with
//!    [`KEEP_OLDER`]. The last line names the record: `plan_hash <hash>
//!    approval_id <id>`.
//! 4. After `a`: more than [`super::approve::OPEN_FOR`] since the record
//!    was received, by either clock ([`Signer::act_too_old`]), or one `status`
//!    ([`Signer::still`]) finding the plan no longer in a state the
//!    action takes under the same hash, and nothing is asked, signed or
//!    sent.
//! 5. The terminal is given back. The lines to confirm on (the plan, the
//!    record's hash and id, what is signed, the key and its
//!    fingerprint), the checks of the command before its question
//!    ([`Signer::act_can_ask`]), then the question of the command (`Roll back
//!    this procedure? [y/N]`, `Keep this procedure as it is? [y/N]`, in
//!    the display language), read after dropping what was typed before;
//!    only `y`, `Y` or `yes` is a yes. A rollback of a plan the `status`
//!    of step 4 found in `needs_attention` first has [`STATE_NOW`], its
//!    state and reason as the executor gave them. A record whose
//!    `not_after` passed (it is good for less time than
//!    [`super::approve::OPEN_FOR`]) is not asked about ([`EXPIRED`]),
//!    before the question or after the answer. For the second signature of a keep, a key with the
//!    fingerprint of the first signer is refused here
//!    ([`KEEP_SAME_KEY`]); the executor refuses it too
//!    (`second_signer_must_differ`).
//! 6. On a yes, [`PASSPHRASE`], then [`Signer::act_sign_send`] with the
//!    check value of the screen read: it compares it with its record,
//!    ssh-keygen signs (it asks for the passphrase on the terminal;
//!    pezate never reads it), and the request of the command is sent.
//!
//! # After a rollback was signed
//!
//! The request is written in full before the wait is shown (only its
//! answer is awaited in the background), and the full screen shows the
//! wait: the time since it was sent ([`ELAPSED`]; no bar, no percent),
//! and that the screen may be closed ([`ROLLBACK_CLOSE`]). Closing it
//! does not stop the rollback: the executor does not watch the client.
//! The end stays on the screen until Enter: `OK` and the result, `STOP`
//! ([`ROLLBACK_STOP`]) with the code for `needs_attention`, `WARN`
//! ([`ROLLBACK_NO_ANSWER`]) when no answer came. The screen never sends
//! the same signature twice. How it ended ([`Rolled`]) decides what the
//! Menu offers: after an answer of the executor (a refusal, which
//! changed nothing, or an end in `needs_attention`, then under
//! [`ROLLED_HERE_STOP`]) the rollback is offered again, and it needs a
//! new record and a new signature; the executor decides from the state
//! whether it takes it. When no answer was seen, it is not offered again
//! on this screen, and the Menu says the plan's state from `status`
//! instead ([`ROLLED_HERE`]).
//!
//! The review the reader pages is one of
//! [`pezate_review::QuestionKind::ApproveStage1`] (the kinds of
//! pezate-review have none of its own for a rollback or a keep): it only
//! marks, within this process, that the end of this screen was shown.
//! What is signed, and under which namespace (`pezate-rollback/1`,
//! `pezate-keep/1`), is decided by the deciding part alone.

use std::io;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use pezate_exec::{KeptByHand, RolledBackByHand};
use pezate_i18n::Lang;
use pezate_ipc::{PlanStatus, State};
use pezate_render::ident;
use pezate_review::{CheckValue, Confirm, QuestionKind, ReadToEnd, Review};
use pezate_review_read::Reader;
use pezate_term::{Device, Event, Key, Lent, Term, Text, MIN_SIZE};

use super::approve::{review_of, text_width, Outcome, Reopen};

/// The first line after the fixed warnings of a rollback.
pub const ROLLBACK_TAKES: &str = "It can take up to 28 minutes.";
/// The line after the screen of a keep, before its last line.
pub const KEEP_OLDER: &str = "After this, older plans can no longer be rolled back by hand.";
/// The line under the window until its last line was shown.
pub const READ_TO_END: &str = "Read to the end to go on. Line {n} of {m}";
/// The keys of a rollback's screen once its last line was shown.
pub const KEYS_ROLLBACK: &str = "a Roll back...  q Back";
/// The keys of a keep's screen once its last line was shown.
pub const KEYS_KEEP: &str = "a Keep...  q Back";
/// The plan is no longer in a state the action takes, under the same
/// hash.
pub const CHANGED: &str =
    "This plan changed while you were reading it. Open it again from the Menu.";
/// [`super::approve::OPEN_FOR`] passed.
pub const TOO_OLD: &str =
    "You opened this plan more than 15 minutes ago. Open it again from the Menu.";
/// The line before ssh-keygen starts.
pub const PASSPHRASE: &str =
    "ssh-keygen now asks for your passphrase. Nothing appears while you type.";
/// The first line of the wait.
pub const WAIT_TITLE: &str = "Rolling back {plan}";
/// The time since the rollback was sent.
pub const ELAPSED: &str = "Elapsed: {time} (up to 28 minutes)";
/// What the executor does meanwhile.
pub const ROLLBACK_FIRST: &str =
    "pezate first waits for the package manager, then switches the restore point.";
/// The screen may be closed.
pub const ROLLBACK_CLOSE: &str =
    "You can close this screen. The rollback goes on; do not start it again.";
/// The keys of the wait.
pub const KEYS_WAIT: &str = "q Close";
/// The keys of the end of a rollback.
pub const KEYS_END: &str = "Enter Back";
/// A rollback that needs a reboot to finish.
pub const ROLLBACK_REBOOT: &str = "Reboot the server to finish.";
/// A rollback that ended in `needs_attention`.
pub const ROLLBACK_STOP: &str = "STOP  The rollback did not complete. Nothing else will start until a person checks the server.";
/// No answer came.
pub const ROLLBACK_NO_ANSWER: &str = "WARN  No answer yet. The rollback may still be running. Look at the plan's state here; do not start it again.";
/// The Menu's line for a plan rolled back from this screen, once it is
/// no longer being rolled back.
pub const ROLLED_HERE: &str = "You signed a rollback of this plan here. Its state now: {state}. To sign again, close and reopen the dashboard.";
/// The Menu's line over `Roll back this plan` for a plan whose rollback
/// signed on this screen ended in `needs_attention`.
pub const ROLLED_HERE_STOP: &str = "The rollback signed here did not complete. Before you sign a new one, open this plan to see why it stopped, and check the server by hand.";
/// The line before the question of a rollback of a plan in
/// `needs_attention`: its state and reason, as the last `status` gave
/// them.
pub const STATE_NOW: &str = "State now: {state} ({reason}).";
/// The record's `not_after` passed before the question.
pub const EXPIRED: &str =
    "The time to sign this ended at {time}. Nothing was signed. Open it again from the Menu.";
/// The title of the choice of the reason of a keep.
pub const KEEP_CHOOSE: &str = "Keep it as it is: choose the reason";
/// Go back without choosing a reason.
pub const GO_BACK: &str = "Go back";
/// `fixed_by_hand`.
pub const FIXED_BY_HAND: &str = "I repaired the server by hand (fixed_by_hand)";
/// `accepted_as_is`.
pub const ACCEPTED_AS_IS: &str = "I checked the server and accept it as it is (accepted_as_is)";
/// The keys of the choice of the reason.
pub const KEYS_CHOOSE: &str = "Up/Down Choose  Enter Go on  q Back";
/// The first of two signatures of a keep was taken.
pub const KEEP_SIGNED_FIRST: &str = "Signed (1 of 2). A second person must sign before the time below: they open pezate on their own account, choose this plan, Keep it as it is, and the same reason.";
/// The time left for the second signature.
pub const KEEP_TIME_LEFT: &str = "Time left: {min} min (until {time}).";
/// `keep_awaits_second`: the first person chose the other reason.
pub const KEEP_OTHER_REASON: &str = "The first person signed with the other reason. Nothing was changed. If you agree with it, go back and choose that reason.";
/// The second signature of a keep with the key of the first.
pub const KEEP_SAME_KEY: &str = "This key already made the first signature. A second person must sign with their own key. Nothing was changed.";

/// The event of a rollback signed on this screen.
pub const EV_ROLLBACK: &str = "rollback signed on this screen";
/// The event of a rollback signed on this screen that the executor
/// refused.
pub const EV_ROLLBACK_REFUSED: &str = "rollback refused";
/// The event of a keep signed on this screen.
pub const EV_KEPT: &str = "keep signed on this screen";

/// The question of a rollback: the one of `pezate rollback`.
pub const ROLLBACK_ASK: &str = "Roll back this procedure?";
/// The question of a keep: the one of `pezate keep`.
pub const KEEP_ASK: &str = "Keep this procedure as it is?";
/// The answer was not yes: the words of `pezate rollback`.
pub const NOT_ROLLED_BACK: &str = "not rolled back";
/// The answer was not yes: the words of `pezate keep`.
pub const NOT_KEPT: &str = "not kept";

/// The key and English text of the fixed lines of this module that the
/// tables of `pezate-i18n` carry (under `dash.`).
pub const KEYED: &[(&str, &str)] = &[
    ("dash.rb_takes", ROLLBACK_TAKES),
    ("dash.keep_older", KEEP_OLDER),
    ("dash.sign_read_to_end", READ_TO_END),
    ("dash.keys_rollback", KEYS_ROLLBACK),
    ("dash.keys_keep", KEYS_KEEP),
    ("dash.sign_changed", CHANGED),
    ("dash.sign_too_old", TOO_OLD),
    ("dash.passphrase", PASSPHRASE),
    ("dash.rb_wait_title", WAIT_TITLE),
    ("dash.rb_elapsed", ELAPSED),
    ("dash.rb_first", ROLLBACK_FIRST),
    ("dash.rb_close", ROLLBACK_CLOSE),
    ("dash.keys_wait", KEYS_WAIT),
    ("dash.keys_end", KEYS_END),
    ("dash.rb_reboot", ROLLBACK_REBOOT),
    ("dash.rb_stop", ROLLBACK_STOP),
    ("dash.rb_no_answer", ROLLBACK_NO_ANSWER),
    ("dash.rolled_here", ROLLED_HERE),
    ("dash.keep_choose", KEEP_CHOOSE),
    ("dash.keep_go_back", GO_BACK),
    ("dash.keep_fixed", FIXED_BY_HAND),
    ("dash.keep_accepted", ACCEPTED_AS_IS),
    ("dash.keys_choose", KEYS_CHOOSE),
    ("dash.keep_signed_first", KEEP_SIGNED_FIRST),
    ("dash.keep_time_left", KEEP_TIME_LEFT),
    ("dash.keep_other_reason", KEEP_OTHER_REASON),
    ("dash.keep_same_key", KEEP_SAME_KEY),
    ("dash.rolled_here_stop", ROLLED_HERE_STOP),
    ("dash.rb_state_now", STATE_NOW),
    ("dash.sign_expired", EXPIRED),
    ("dash.rb_ask", ROLLBACK_ASK),
    ("dash.keep_ask", KEEP_ASK),
    ("dash.not_rolled_back", NOT_ROLLED_BACK),
    ("dash.not_kept", NOT_KEPT),
    ("dash.ev_rollback", EV_ROLLBACK),
    ("dash.ev_rollback_refused", EV_ROLLBACK_REFUSED),
    ("dash.ev_kept", EV_KEPT),
    // The second stage ([`super::second`]).
    ("dash.second_shows_only", super::second::SHOWS_ONLY),
    ("dash.keys_second", super::second::KEYS_SECOND),
    ("dash.second_step_of", super::second::STEP_OF),
    ("dash.second_step_ask", super::second::STEP_ASK),
    ("dash.second_whole_ask", super::second::WHOLE_ASK),
    ("dash.second_not_decided", super::second::NOT_DECIDED),
    ("dash.second_same_key", super::second::SAME_KEY),
    ("dash.ev_second", super::second::EV_SECOND),
];

/// The ASCII words each translation of [`KEYED`] keeps as they are.
pub const VERBATIM: &[&str] = &["STOP", "WARN", "ssh-keygen"];

/// The person's reasons of a keep, in the order offered after
/// [`GO_BACK`]: the reason sent, and its text.
pub const REASONS: &[(&str, &str)] = &[
    (pezate_approval::keep::FIXED_BY_HAND, FIXED_BY_HAND),
    (pezate_approval::keep::ACCEPTED_AS_IS, ACCEPTED_AS_IS),
];

/// `english` (a text of [`KEYED`]) in `lang`.
pub fn t(lang: Lang, english: &'static str) -> &'static str {
    pezate_i18n::tr_en(lang, KEYED, english)
}

/// Whether the plan `p`, as one `status` answer lists it with the
/// answer's `warnings`, may be kept as it is: `needs_attention` for a
/// reason of the class a signed action of the plan clears
/// ([`pezate_exec::AttentionClass::PlanAction`]), no mark that its diff
/// backup's safety is lost, and no warning that this host's id was
/// cloned. The checks of the executor's keep, made from what `status`
/// gives; the executor still decides.
pub fn keepable(p: &PlanStatus, warnings: &[String]) -> bool {
    p.state == State::NeedsAttention
        && pezate_exec::attention_class(p.reason.as_deref())
            == pezate_exec::AttentionClass::PlanAction
        && p.diff_backup
            .as_ref()
            .is_none_or(|d| d.safety_lost.is_none())
        && !warnings
            .iter()
            .any(|w| w == pezate_ipc::warning::HOST_ID_CLONED)
}

/// The states a manual rollback may start from, as the executor takes
/// them.
pub fn can_roll_back(s: State) -> bool {
    matches!(s, State::Verifying | State::Done | State::NeedsAttention)
}

/// Which of the two actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `pezate rollback`.
    Rollback,
    /// `pezate keep`.
    Keep,
}

/// What the deciding part made ready, as the screen shows it: every text
/// was made by the functions of the command line from the checked record.
#[derive(Debug, Clone)]
pub struct Parts {
    /// Which action.
    pub kind: Kind,
    /// The lines before the rest (the fixed warnings of a rollback;
    /// empty for a keep).
    pub head: String,
    /// The screen of the command without its last line.
    pub body: String,
    /// The check value of the record: its `plan_hash` and `approval_id`.
    pub check: CheckValue,
    /// The lines to confirm on.
    pub confirm: String,
    /// For a keep: the fingerprint of the first of two signers, when one
    /// signed already.
    pub first_signer: Option<String>,
    /// The fingerprint of the key that signs.
    pub fingerprint: String,
    /// The record's `not_after`.
    pub not_after: String,
}

/// A plan's state and reason, as one `status` answer gave them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Now {
    /// Its state.
    pub state: State,
    /// Its reason, if any.
    pub reason: Option<String>,
}

/// How a rollback from this screen ended, for the Menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rolled {
    /// Nothing was signed or sent.
    NotSent,
    /// The executor answered, and the plan is not in `needs_attention`.
    Answered,
    /// The executor answered: the plan is in `needs_attention`. The Menu
    /// offers the rollback again (a new signature), under
    /// [`ROLLED_HERE_STOP`].
    Stopped,
    /// The executor refused it: nothing changed. The Menu offers the
    /// rollback again (a new signature).
    Refused,
    /// No answer was seen (the wait was closed, or the answer did not
    /// come): the Menu does not offer it again ([`ROLLED_HERE`]).
    NoAnswer,
}

/// What [`Signer::act_sign_send`] did.
#[derive(Debug)]
pub enum Sent {
    /// A rollback was signed and its request written in full: its
    /// answer, or the error line, when it comes.
    Rollback(Receiver<Result<RolledBackByHand, String>>),
    /// A keep was signed and sent: the executor's answer.
    Keep(KeptByHand),
}

/// The deciding part: the functions of `pezate rollback` and `pezate
/// keep`. The `pezate` command gives the real one.
pub trait Signer {
    /// One record made ready for one signature at most.
    type Act;

    /// Choose and check the default key, ask for `show_rollback` once and
    /// check the answer. A refusal is the text `pezate rollback` prints.
    fn rollback_prepare(&mut self, plan_id: &str) -> Result<Self::Act, String>;

    /// Choose and check the default key, ask for `show_keep` with
    /// `reason` once and check the answer. A refusal is the text `pezate
    /// keep` prints.
    fn keep_prepare(&mut self, plan_id: &str, reason: &'static str) -> Result<Self::Act, String>;

    /// What the screen shows of `a`.
    fn parts<'a>(&self, a: &'a Self::Act) -> &'a Parts;

    /// Right before the question: from one `status`, whether the plan of
    /// `a` is still in a state the action takes, under the same hash; if
    /// so, its state and reason in that answer.
    fn still(&mut self, a: &Self::Act) -> Result<Now, Reopen>;

    /// Whether [`super::approve::OPEN_FOR`] passed since the record of
    /// `a` was received, by either clock of the deciding part.
    fn act_too_old(&self, a: &Self::Act) -> bool;

    /// The checks the command of `kind` makes before its question.
    fn act_can_ask(&mut self, kind: Kind) -> Result<(), String>;

    /// Sign the record of `a` and send the request of the command, when
    /// `drawn` is the check value of that record. A rollback's request is
    /// written in full before this returns; only its answer is awaited
    /// in the background.
    fn act_sign_send(&mut self, a: Self::Act, drawn: &CheckValue) -> Result<Sent, String>;
}

impl Signer for super::approve::ReadOnly {
    type Act = std::convert::Infallible;

    fn rollback_prepare(&mut self, _: &str) -> Result<Self::Act, String> {
        match *self {}
    }
    fn keep_prepare(&mut self, _: &str, _: &'static str) -> Result<Self::Act, String> {
        match *self {}
    }
    fn parts<'a>(&self, a: &'a Self::Act) -> &'a Parts {
        match *a {}
    }
    fn still(&mut self, a: &Self::Act) -> Result<Now, Reopen> {
        match *a {}
    }
    fn act_too_old(&self, a: &Self::Act) -> bool {
        match *a {}
    }
    fn act_can_ask(&mut self, _: Kind) -> Result<(), String> {
        match *self {}
    }
    fn act_sign_send(&mut self, a: Self::Act, _: &CheckValue) -> Result<Sent, String> {
        match a {}
    }
}

/// The screen read before the signature: for a rollback, the fixed
/// warnings, [`ROLLBACK_TAKES`], then the screen of `pezate rollback`;
/// for a keep, the screen of `pezate keep` and [`KEEP_OLDER`]; last the
/// line that names the record.
pub fn screen_of(p: &Parts, lang: Lang) -> Option<String> {
    let (plan_hash, approval_id) = p.check.approval_ids()?;
    let mut o = String::new();
    match p.kind {
        Kind::Rollback => {
            o.push_str(&p.head);
            o.push_str(t(lang, ROLLBACK_TAKES));
            o.push_str("\n\n");
            o.push_str(&p.body);
        }
        Kind::Keep => {
            o.push_str(&p.body);
            o.push_str(t(lang, KEEP_OLDER));
            o.push('\n');
        }
    }
    o.push_str(&crate::screen::record_ids_line(plan_hash, approval_id));
    Some(o)
}

/// What the Menu says of a plan rolled back from this screen, from the
/// last `status`: nothing while it is being rolled back (the Menu then
/// says [`super::menu::ROLLING_BACK`]).
pub fn rolled_here_line(state: State, lang: Lang) -> Option<String> {
    (state != State::RollingBack).then(|| {
        pezate_i18n::subst(
            t(lang, ROLLED_HERE),
            &[("state", &ident(&crate::status::state_name(state)))],
        )
    })
}

/// What the clock says for the screens of this module.
pub struct Clock<'a> {
    /// The display language of the texts of this module.
    pub lang: Lang,
    /// The clock the wait is measured by.
    pub now: &'a mut dyn FnMut() -> Instant,
    /// The system time in seconds since the epoch (`None` when it cannot
    /// be read), against the record's `not_after`.
    pub wall: fn() -> Option<i64>,
}

/// Whether the record's `not_after` passed at the system time `now`: a
/// `not_after` that does not parse has passed; an unknown time is left
/// to the executor, which checks it too.
pub fn expired(not_after: &str, now: Option<i64>) -> bool {
    match (pezate_ipc::utc::parse(not_after), now) {
        (None, _) => true,
        (Some(end), Some(now)) => now >= end,
        (Some(_), None) => false,
    }
}

/// The line before the question of a rollback of a plan in
/// `needs_attention` ([`STATE_NOW`]); none for another state or a keep.
pub fn state_now_line(kind: Kind, now: &Now, lang: Lang) -> Option<String> {
    (kind == Kind::Rollback && now.state == State::NeedsAttention).then(|| {
        pezate_i18n::subst(
            t(lang, STATE_NOW),
            &[
                ("state", &ident(&crate::status::state_name(now.state))),
                ("reason", &ident(now.reason.as_deref().unwrap_or("-"))),
            ],
        )
    })
}

fn is_back(k: &Key) -> bool {
    matches!(k, Key::Char('q') | Key::Esc | Key::Ctrl('c' | 'z' | '\\'))
}

/// The rows of a page on a screen of `cols` x `rows`: a border with
/// `title`, `lines` folded in `| ... |`, a border, an empty line, then
/// `bottom`.
fn page(cols: usize, rows: usize, title: &str, lines: &[String], bottom: &str) -> Vec<Text> {
    let w = cols - 4;
    let h = rows - 4;
    let mut folded = Vec::new();
    for l in lines {
        if l.is_empty() {
            folded.push(Text::own(""));
        } else {
            folded.extend(Text::own(l).wrap(w));
        }
    }
    let head = super::border_part(title, cols - 2);
    let mut out = vec![Text::own(&format!("+{head}+"))];
    for i in 0..h {
        let line = folded.get(i).map_or("", Text::as_str);
        let pad = w.saturating_sub(pezate_i18n::width(line));
        out.push(Text::own(&format!("| {line}{} |", " ".repeat(pad))));
    }
    out.push(Text::own(&format!("+{}+", "-".repeat(cols - 2))));
    out.push(Text::own(""));
    let bottom = Text::own(&format!(" {bottom}"));
    out.push(
        bottom
            .wrap(cols.max(2))
            .into_iter()
            .next()
            .unwrap_or(bottom),
    );
    out
}

fn too_small(cols: usize, lang: Lang) -> Vec<Text> {
    Text::own(super::t(lang, super::TOO_SMALL)).wrap(cols.max(2))
}

fn big(size: pezate_term::Size) -> bool {
    size.cols >= MIN_SIZE.cols && size.rows >= MIN_SIZE.rows
}

pub(super) fn plan_title(plan_id: &str, lang: Lang) -> String {
    pezate_i18n::subst(
        super::t(lang, super::T_PLAN),
        &[("plan_id", &ident(plan_id))],
    )
}

/// Split `text` into its lines.
pub(super) fn lines_of(text: &str) -> Vec<String> {
    text.lines().map(str::to_string).collect()
}

/// Write each line of `text` in line form.
pub(super) fn write_lines<D: Device>(lent: &mut Lent<D>, text: &str) -> io::Result<()> {
    for line in text.lines() {
        lent.write_line(&Text::own(line))?;
    }
    Ok(())
}

/// The end of the line form, as an approval's
/// ([`super::approve::BACK`]).
pub(super) fn finish<D: Device>(lent: Lent<D>, lang: Lang) -> io::Result<Term<D>> {
    super::approve::finish(lent, lang)
}

/// Whether the error line `e` is the executor's refusal with `code`.
pub(super) fn refused_with(e: &str, code: &str) -> bool {
    e.starts_with(&format!("executor refused: {code} ("))
}

/// The choice of the reason of a keep on `term`: `None` for Go back (the
/// first position) or any key that goes back.
fn choose_reason<D: Device>(
    term: &mut Term<D>,
    plan_id: &str,
    lang: Lang,
) -> io::Result<Option<&'static str>> {
    let mut at = 0usize;
    let mut size = match term.size() {
        Some(s) => s,
        None => return Ok(None),
    };
    loop {
        let (cols, rows) = (usize::from(size.cols), usize::from(size.rows));
        if big(size) {
            let mut lines = vec![plan_title(plan_id, lang), String::new()];
            let texts = std::iter::once(GO_BACK).chain(REASONS.iter().map(|(_, x)| *x));
            for (i, x) in texts.enumerate() {
                let mark = if i == at { "(*)" } else { "( )" };
                lines.push(format!("{mark} {}", t(lang, x)));
            }
            let rows_out = page(
                cols,
                rows,
                t(lang, KEEP_CHOOSE),
                &lines,
                t(lang, KEYS_CHOOSE),
            );
            let cursor = u16::try_from(3 + at).ok().map(|r| (r, 2));
            term.paint(&rows_out, cursor)?;
        } else {
            term.paint(&too_small(cols, lang), None)?;
        }
        match term.next_event(None)? {
            Event::Key(k) if is_back(&k) => return Ok(None),
            Event::Key(Key::Up | Key::Char('k')) => at = at.saturating_sub(1),
            Event::Key(Key::Down | Key::Char('j')) => at = (at + 1).min(REASONS.len()),
            Event::Key(Key::Enter) if big(size) => {
                return Ok(at.checked_sub(1).and_then(|i| REASONS.get(i)).map(|r| r.0));
            }
            Event::Resize(s) => size = s,
            Event::Closed => return Ok(None),
            _ => {}
        }
    }
}

/// How the reading ended.
pub(super) enum Read {
    /// A key that goes back, or the end of input: nothing was read.
    Back,
    /// `a` after the last line was shown.
    Go(ReadToEnd),
}

/// Page `review` on `term` until `a` after its last line was shown, or
/// a key that goes back. What was typed before the end was shown is
/// dropped.
pub(super) fn read_to_end<D: Device>(
    term: &mut Term<D>,
    review: &Review,
    title: &str,
    keys: &str,
    lang: Lang,
) -> io::Result<Read> {
    let Some(mut size) = term.size() else {
        return Ok(Read::Back);
    };
    'layout: loop {
        let (cols, rows) = (usize::from(size.cols), usize::from(size.rows));
        let mut reader = Reader::new(review, text_width(size.cols), rows.saturating_sub(4));
        loop {
            let was_read = reader.was_read_to_end();
            if big(size) {
                let (n, m) = reader.position();
                let bottom = if was_read {
                    keys.to_string()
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
                term.paint(&page(cols, rows, title, &lines, &bottom), None)?;
                reader.drawn();
                if !was_read && reader.was_read_to_end() {
                    // The end is on the screen now: nothing typed or
                    // pasted before it answers it.
                    term.discard_input()?;
                    continue;
                }
            } else {
                term.paint(&too_small(cols, lang), None)?;
            }
            let k = match term.next_event(None)? {
                Event::Key(k) => k,
                Event::Resize(s) => {
                    // The end has to be shown again.
                    size = s;
                    continue 'layout;
                }
                Event::Closed => return Ok(Read::Back),
                Event::Paste(_) | Event::Timeout => continue,
            };
            if is_back(&k) {
                return Ok(Read::Back);
            }
            if !big(size) {
                continue;
            }
            match k {
                Key::Up | Key::Char('k') => reader.line_up(),
                Key::Down | Key::Char('j') => reader.line_down(),
                Key::PageUp => reader.page_up(),
                Key::PageDown | Key::Char(' ') => reader.page_down(),
                Key::Home | Key::Char('g') => reader.home(),
                Key::End | Key::Char('G') => reader.end(),
                Key::Char('a') => {
                    if let Some(read) = reader.read_to_end() {
                        return Ok(Read::Go(read));
                    }
                }
                _ => {}
            }
        }
    }
}

/// Roll back `plan_id` on `term` (see the module); how it ended, for the
/// Menu.
pub fn rollback<D: Device, S: Signer>(
    term: Term<D>,
    dec: &mut S,
    plan_id: &str,
    clock: Clock<'_>,
) -> io::Result<(Term<D>, Outcome, Rolled)> {
    let a = match dec.rollback_prepare(plan_id) {
        Ok(a) => a,
        Err(e) => return Ok((term, Outcome::Notice(lines_of(&e)), Rolled::NotSent)),
    };
    signed(term, dec, a, plan_id, clock)
}

/// Keep `plan_id` as it is on `term` (see the module).
pub fn keep<D: Device, S: Signer>(
    mut term: Term<D>,
    dec: &mut S,
    plan_id: &str,
    clock: Clock<'_>,
) -> io::Result<(Term<D>, Outcome)> {
    let Some(reason) = choose_reason(&mut term, plan_id, clock.lang)? else {
        return Ok((term, Outcome::Back));
    };
    let a = match dec.keep_prepare(plan_id, reason) {
        Ok(a) => a,
        Err(e) => {
            let mut lines = Vec::new();
            if refused_with(&e, pezate_exec::KEEP_AWAITS_SECOND) {
                lines.push(t(clock.lang, KEEP_OTHER_REASON).to_string());
            }
            lines.extend(lines_of(&e));
            return Ok((term, Outcome::Notice(lines)));
        }
    };
    signed(term, dec, a, plan_id, clock).map(|(term, out, _)| (term, out))
}

pub(super) fn reopen(r: Reopen, lang: Lang) -> Outcome {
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

fn signed<D: Device, S: Signer>(
    mut term: Term<D>,
    dec: &mut S,
    a: S::Act,
    plan_id: &str,
    clock: Clock<'_>,
) -> io::Result<(Term<D>, Outcome, Rolled)> {
    let Clock { lang, now, wall } = clock;
    let not_sent = |term: Term<D>, out: Outcome| -> io::Result<(Term<D>, Outcome, Rolled)> {
        Ok((term, out, Rolled::NotSent))
    };
    let opened = now();
    let parts = dec.parts(&a).clone();
    let too_long = |e: &str| Outcome::Notice(lines_of(e));
    let Some(screen) = screen_of(&parts, lang) else {
        return not_sent(term, too_long("refusing to continue: review_refused"));
    };
    let Some(review) = review_of(&screen, parts.check.clone()) else {
        return not_sent(term, too_long("refusing to continue: review_refused"));
    };
    let keys = match parts.kind {
        Kind::Rollback => t(lang, KEYS_ROLLBACK),
        Kind::Keep => t(lang, KEYS_KEEP),
    };
    let read = match read_to_end(&mut term, &review, &plan_title(plan_id, lang), keys, lang)? {
        Read::Back => return not_sent(term, Outcome::Back),
        Read::Go(read) => read,
    };
    let old = |now: &mut dyn FnMut() -> Instant, dec: &S, a: &S::Act| {
        now().saturating_duration_since(opened) >= super::approve::OPEN_FOR || dec.act_too_old(a)
    };
    if old(now, dec, &a) {
        return not_sent(term, reopen(Reopen::TooOld, lang));
    }
    let state = match dec.still(&a) {
        Ok(n) => n,
        Err(r) => return not_sent(term, reopen(r, lang)),
    };
    let expired_line =
        || pezate_i18n::subst(t(lang, EXPIRED), &[("time", &ident(&parts.not_after))]);
    let done = |lent: Lent<D>, lang: Lang| -> io::Result<(Term<D>, Outcome, Rolled)> {
        Ok((
            finish(lent, lang)?,
            Outcome::Done { event: None },
            Rolled::NotSent,
        ))
    };
    // From here the terminal is in line form: no key reader exists.
    let mut lent = term.hand_back()?;
    write_lines(&mut lent, &parts.confirm)?;
    if let Some(l) = state_now_line(parts.kind, &state, lang) {
        write_lines(&mut lent, &l)?;
    }
    if let Err(e) = dec.act_can_ask(parts.kind) {
        write_lines(&mut lent, &e)?;
        return done(lent, lang);
    }
    if parts.kind == Kind::Keep && parts.first_signer.as_deref() == Some(&parts.fingerprint) {
        write_lines(&mut lent, t(lang, KEEP_SAME_KEY))?;
        return done(lent, lang);
    }
    // The record is good for less time than the screen waits
    // ([`super::approve::OPEN_FOR`]): past its `not_after`, no question.
    if expired(&parts.not_after, wall()) {
        write_lines(&mut lent, &expired_line())?;
        return done(lent, lang);
    }
    let (ask, no) = match parts.kind {
        Kind::Rollback => (ROLLBACK_ASK, NOT_ROLLED_BACK),
        Kind::Keep => (KEEP_ASK, NOT_KEPT),
    };
    let yes = lent.confirm(t(lang, ask));
    let confirmed = match Confirm::new(&review, read, yes) {
        Ok(c) if c.question() == QuestionKind::ApproveStage1 => c,
        _ => {
            write_lines(&mut lent, t(lang, no))?;
            return done(lent, lang);
        }
    };
    // The time the answer took counts too.
    if old(now, dec, &a) {
        write_lines(&mut lent, t(lang, TOO_OLD))?;
        return done(lent, lang);
    }
    if expired(&parts.not_after, wall()) {
        write_lines(&mut lent, &expired_line())?;
        return done(lent, lang);
    }
    write_lines(&mut lent, t(lang, PASSPHRASE))?;
    match dec.act_sign_send(a, confirmed.check()) {
        Err(e) => {
            if refused_with(&e, "second_signer_must_differ") {
                write_lines(&mut lent, t(lang, KEEP_SAME_KEY))?;
            }
            write_lines(&mut lent, &e)?;
            done(lent, lang)
        }
        Ok(Sent::Keep(k)) => {
            let text = keep_result(&k, &parts.not_after, wall(), lang);
            write_lines(&mut lent, &text.join("\n"))?;
            Ok((
                finish(lent, lang)?,
                Outcome::Done {
                    event: Some(EV_KEPT),
                },
                Rolled::NotSent,
            ))
        }
        Ok(Sent::Rollback(rx)) => {
            let term = lent.take_back()?;
            let (term, rolled) = wait(term, plan_id, &rx, lang, now)?;
            let event = if rolled == Rolled::Refused {
                EV_ROLLBACK_REFUSED
            } else {
                EV_ROLLBACK
            };
            Ok((term, Outcome::Done { event: Some(event) }, rolled))
        }
    }
}

/// The lines that say how a keep ended: the first of two signatures
/// ([`KEEP_SIGNED_FIRST`] and the time left until the record's
/// `not_after`, by the system time `now`), or the line of `pezate keep`.
pub fn keep_result(k: &KeptByHand, not_after: &str, now: Option<i64>, lang: Lang) -> Vec<String> {
    if !k.second_needed {
        return vec![pezate_render::heading::KEPT.to_string()];
    }
    let mut out = vec![t(lang, KEEP_SIGNED_FIRST).to_string()];
    if let (Some(end), Some(now)) = (pezate_ipc::utc::parse(not_after), now) {
        let min = (end - now).max(0).div_euclid(60);
        out.push(pezate_i18n::subst(
            t(lang, KEEP_TIME_LEFT),
            &[("min", &min.to_string()), ("time", &ident(not_after))],
        ));
    }
    out
}

/// `m:ss` of `d`.
fn minutes(d: Duration) -> String {
    let s = d.as_secs();
    format!("{}:{:02}", s / 60, s % 60)
}

/// The lines of the end of a rollback from its answer: `OK` and the
/// result of `pezate rollback` (and [`ROLLBACK_REBOOT`] when a reboot
/// is awaited); [`ROLLBACK_STOP`] and the result for `needs_attention`;
/// a refusal as the command says it; [`ROLLBACK_NO_ANSWER`] and the error
/// when no answer came.
pub fn rollback_end(got: &Result<RolledBackByHand, String>, lang: Lang) -> Vec<String> {
    let mut out = Vec::new();
    match got {
        Ok(r) if r.state == State::NeedsAttention => {
            out.push(t(lang, ROLLBACK_STOP).to_string());
            out.extend(lines_of(&crate::screen::rollback_result(r)));
        }
        Ok(r) => {
            out.push("OK".to_string());
            out.extend(lines_of(&crate::screen::rollback_result(r)));
            if r.state == State::AwaitingReboot {
                out.push(t(lang, ROLLBACK_REBOOT).to_string());
            }
        }
        Err(e) if e.starts_with("executor refused: ") => out.extend(lines_of(e)),
        Err(e) => {
            out.push(t(lang, ROLLBACK_NO_ANSWER).to_string());
            out.extend(lines_of(e));
        }
    }
    out
}

/// How the answer `got` of a rollback ended it, for the Menu.
pub fn rolled_of(got: &Result<RolledBackByHand, String>) -> Rolled {
    match got {
        Ok(r) if r.state == State::NeedsAttention => Rolled::Stopped,
        Ok(_) => Rolled::Answered,
        Err(e) if e.starts_with("executor refused: ") => Rolled::Refused,
        Err(_) => Rolled::NoAnswer,
    }
}

/// The wait after a rollback was signed (see the module): until its
/// answer, then its end until Enter; `q` closes it at any time. How it
/// ended: [`Rolled::NoAnswer`] when it was closed before the answer.
fn wait<D: Device>(
    mut term: Term<D>,
    plan_id: &str,
    rx: &Receiver<Result<RolledBackByHand, String>>,
    lang: Lang,
    now: &mut dyn FnMut() -> Instant,
) -> io::Result<(Term<D>, Rolled)> {
    let sent = now();
    let mut end: Option<Vec<String>> = None;
    let mut rolled = Rolled::NoAnswer;
    let title = plan_title(plan_id, lang);
    loop {
        if end.is_none() {
            end = match rx.try_recv() {
                Ok(got) => {
                    rolled = rolled_of(&got);
                    Some(rollback_end(&got, lang))
                }
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => {
                    Some(rollback_end(&Err("no answer".into()), lang))
                }
            };
        }
        let Some(size) = term.size() else {
            return Ok((term, rolled));
        };
        let (cols, rows) = (usize::from(size.cols), usize::from(size.rows));
        let at = now();
        let elapsed = at.saturating_duration_since(sent);
        if !big(size) {
            term.paint(&too_small(cols, lang), None)?;
        } else if let Some(lines) = &end {
            term.paint(&page(cols, rows, &title, lines, t(lang, KEYS_END)), None)?;
        } else {
            let lines = vec![
                pezate_i18n::subst(t(lang, WAIT_TITLE), &[("plan", &ident(plan_id))]),
                pezate_i18n::subst(t(lang, ELAPSED), &[("time", &minutes(elapsed))]),
                t(lang, ROLLBACK_FIRST).to_string(),
                t(lang, ROLLBACK_CLOSE).to_string(),
            ];
            term.paint(&page(cols, rows, &title, &lines, t(lang, KEYS_WAIT)), None)?;
        }
        // Wake at the next whole second of the wait.
        let timeout = match end {
            Some(_) => None,
            None => Some(Duration::from_secs(elapsed.as_secs() + 1).saturating_sub(elapsed)),
        };
        match term.next_event(timeout)? {
            Event::Closed => return Ok((term, rolled)),
            Event::Key(Key::Ctrl('c' | 'z' | '\\')) => return Ok((term, rolled)),
            Event::Key(Key::Enter) if end.is_some() => return Ok((term, rolled)),
            Event::Key(Key::Char('q') | Key::Esc) if end.is_none() => return Ok((term, rolled)),
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "dashboard_signed_tests.rs"]
mod tests;

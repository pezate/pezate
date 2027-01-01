// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The second approval of a plan (stage 2, `pezate approve --dangerous`)
//! from the Menu of `pezate dashboard`.
//!
//! The drawing part is here; the deciding part is the [`Seconder`] the
//! `pezate` command gives, which calls the same functions as `pezate
//! approve --dangerous`: this module chooses no key, makes no record,
//! signs nothing and builds no request.
//!
//! # The way
//!
//! 1. Only from the Menu (`Second approval`), for a plan the last
//!    `status` shows in `awaiting_second`: no single key starts it, and
//!    the result of a first approval does not go on to it.
//! 2. [`Seconder::second_prepare`]: the default approval key is chosen
//!    and checked, the executor is asked once (`show_second`), and the
//!    answer is checked (`check::stage2`, as the command does). A refusal
//!    is shown as the command line says it.
//! 3. The screen is read to the end as an approval is
//!    ([`super::signed::read_to_end`]; `a` goes on only after the last
//!    line was drawn, and what was typed before it is dropped). It starts
//!    with [`SHOWS_ONLY`] (the count of marked steps), then the line of
//!    `pezate approve --dangerous` when the auditor did not review the
//!    plan, then each marked step as the command shows it; the last line
//!    names the record: `plan_hash <hash> approval_id <id>`.
//! 4. After `a`: more than [`super::approve::OPEN_FOR`] since the record
//!    was received, by either clock, or one `status`
//!    ([`Seconder::second_still`]) finding the plan no longer in
//!    `awaiting_second` under the same hash, and nothing is asked,
//!    signed or sent.
//! 5. The terminal is given back. The lines to confirm on (the plan, the
//!    record's hash and id, what is signed, the key of the first approval
//!    when the executor says it, the key that signs and its fingerprint)
//!    and the checks of the command before its questions
//!    ([`Seconder::second_can_ask`]). When the configuration read now
//!    says `approval.second_signer = "other"` ([`Parts::other_required`])
//!    and the key that signs is the one of the first approval (known
//!    only when the executor says it), it is refused here, before any
//!    question ([`SAME_KEY`]). With `same`, or when the setting is not
//!    known, the screen does not refuse it: the executor decides
//!    (`second_signer_must_differ`, said with the same line). A record
//!    past its `not_after` is not asked about
//!    ([`super::signed::EXPIRED`]).
//! 6. The questions of the command, one by one, each read after dropping
//!    what was typed before (only `y`, `Y` or `yes` is a yes): first the
//!    whole plan when the auditor did not review it ([`WHOLE_ASK`]), then
//!    each marked step, under [`STEP_OF`] and the step as the command
//!    shows it ([`STEP_ASK`]).
//! 7. Any answer but a yes, to any question, only goes back: nothing is
//!    signed or sent, nothing is kept of the answers given (the record
//!    is dropped, so the next time starts from the first question), and
//!    [`NOT_DECIDED`] says until when the plan waits. This differs from
//!    `pezate approve --dangerous`, where such an answer rejects the
//!    whole plan; a rejection is only the Menu's `Reject`.
//! 8. On a yes to every question, the clocks and `not_after` are checked
//!    again (the answers may have taken long), and one more `status`
//!    ([`Seconder::second_still`]) must still find the plan in
//!    `awaiting_second` under the same hash (it may have been rejected
//!    or replaced while the questions were asked); then
//!    [`super::signed::PASSPHRASE`],
//!    then [`Seconder::second_sign_send`] with the check value of the
//!    screen read: it compares it with its record, ssh-keygen signs the
//!    executor's stage-2 record bytes (it asks for the passphrase on the
//!    terminal; pezate never reads it), and the request of the command
//!    is sent.
//!
//! A record with no marked step and no question on the whole plan is
//! refused before anything is shown ([`NOTHING_TO_CONFIRM`]): there
//! would be nothing to say yes to.
//!
//! The review the reader pages is one of
//! [`pezate_review::QuestionKind::ApproveStage1`] (pezate-review has no
//! kind of its own for the second stage): it only marks, within this
//! process, that the end of this screen was shown. What is signed, and
//! under which namespace, is decided by the deciding part alone.

use std::io;

use pezate_i18n::Lang;
use pezate_render::ident;
use pezate_review::{CheckValue, Confirm, QuestionKind};
use pezate_term::{Device, Lent, Term};

use super::approve::{review_of, Outcome, Reopen};
use super::signed::{self, Clock, Read};

/// The first line of the screen read.
pub const SHOWS_ONLY: &str =
    "Second approval. This shows only the {k} marked steps, not the whole plan.";
/// The keys of the screen once its last line was shown.
pub const KEYS_SECOND: &str = "a Second approval...  q Back";
/// The line over each step in line form.
pub const STEP_OF: &str = "Step {i} ({n} of {k})";
/// The question of each step.
pub const STEP_ASK: &str = "Approve this step?";
/// The question of the whole plan when the auditor did not review it:
/// the one of `pezate approve --dangerous`.
pub const WHOLE_ASK: &str = "Approve this procedure although the auditor did not review it?";
/// Any answer but a yes.
pub const NOT_DECIDED: &str = "Not approved and not rejected. The plan still waits for its second approval until {time}. Next time, every step is asked again.";
/// The key that signs is the one of the first approval.
pub const SAME_KEY: &str = "This key made the first approval. The second approval needs another person's key. Nothing was signed.";
/// The refusal of a record that has nothing to ask about: no marked step
/// and no question on the whole plan.
pub const NOTHING_TO_CONFIRM: &str = "refusing to continue: nothing_to_confirm";
/// The event of a second approval signed on this screen.
pub const EV_SECOND: &str = "second approval signed on this screen";

/// `english` (a text of [`super::signed::KEYED`]) in `lang`.
fn t(lang: Lang, english: &'static str) -> &'static str {
    signed::t(lang, english)
}

/// What the deciding part made ready, as the screen shows it: every text
/// was made by the functions of the command line from the checked
/// records.
#[derive(Debug, Clone)]
pub struct Parts {
    /// The line of `pezate approve --dangerous` when the auditor did not
    /// review the plan (the whole plan is asked about first).
    pub not_reviewed: Option<String>,
    /// Each marked step: its index and the text the command shows before
    /// its question, in order.
    pub steps: Vec<(usize, String)>,
    /// The check value of the record: its `plan_hash` and `approval_id`.
    pub check: CheckValue,
    /// The lines to confirm on.
    pub confirm: String,
    /// The fingerprint of the key of the first approval, when the
    /// executor says it.
    pub first_signer: Option<String>,
    /// Whether the configuration read now says
    /// `approval.second_signer = "other"` (the second approval needs
    /// another person's key). `false` for `same` and when it is not
    /// known: then only the executor refuses the same key.
    pub other_required: bool,
    /// The fingerprint of the key that signs.
    pub fingerprint: String,
    /// The first approval's `not_after`: until when the plan waits.
    pub not_after: String,
}

/// The deciding part: the functions of `pezate approve --dangerous`. The
/// `pezate` command gives the real one.
pub trait Seconder {
    /// One record made ready for one signature at most.
    type Second;

    /// Choose and check the default key, ask for `show_second` once and
    /// check the answer. A refusal is the text `pezate approve
    /// --dangerous` prints.
    fn second_prepare(&mut self, plan_id: &str) -> Result<Self::Second, String>;

    /// What the screen shows of `a`.
    fn second_parts<'a>(&self, a: &'a Self::Second) -> &'a Parts;

    /// Right before the questions: from one `status`, whether the plan of
    /// `a` still waits for its second approval, under the same hash.
    fn second_still(&mut self, a: &Self::Second) -> Result<(), Reopen>;

    /// Whether [`super::approve::OPEN_FOR`] passed since the record of
    /// `a` was received, by either clock of the deciding part.
    fn second_too_old(&self, a: &Self::Second) -> bool;

    /// The checks `pezate approve --dangerous` makes before its
    /// questions.
    fn second_can_ask(&mut self) -> Result<(), String>;

    /// Sign the stage-2 record of `a` and send the request of the
    /// command, when `drawn` is the check value of that record; the lines
    /// that say the result.
    fn second_sign_send(&mut self, a: Self::Second, drawn: &CheckValue) -> Result<String, String>;
}

impl Seconder for super::approve::ReadOnly {
    type Second = std::convert::Infallible;

    fn second_prepare(&mut self, _: &str) -> Result<Self::Second, String> {
        match *self {}
    }
    fn second_parts<'a>(&self, a: &'a Self::Second) -> &'a Parts {
        match *a {}
    }
    fn second_still(&mut self, a: &Self::Second) -> Result<(), Reopen> {
        match *a {}
    }
    fn second_too_old(&self, a: &Self::Second) -> bool {
        match *a {}
    }
    fn second_can_ask(&mut self) -> Result<(), String> {
        match *self {}
    }
    fn second_sign_send(&mut self, a: Self::Second, _: &CheckValue) -> Result<String, String> {
        match a {}
    }
}

/// The screen read before the questions: [`SHOWS_ONLY`], the line on
/// the auditor when there is one, each marked step, then the line that
/// names the record.
pub fn screen_of(p: &Parts, lang: Lang) -> Option<String> {
    let (plan_hash, approval_id) = p.check.approval_ids()?;
    let mut o = pezate_i18n::subst(t(lang, SHOWS_ONLY), &[("k", &p.steps.len().to_string())]);
    o.push('\n');
    if let Some(l) = &p.not_reviewed {
        o.push_str(l);
        o.push('\n');
    }
    for (_, text) in &p.steps {
        o.push_str(text);
    }
    o.push('\n');
    o.push_str(&crate::screen::record_ids_line(plan_hash, approval_id));
    Some(o)
}

/// [`NOT_DECIDED`] for a plan that waits until `not_after`.
pub fn not_decided_line(not_after: &str, lang: Lang) -> String {
    pezate_i18n::subst(t(lang, NOT_DECIDED), &[("time", &ident(not_after))])
}

/// [`STEP_OF`] for the step `i`, the `n`th of `k`.
pub fn step_of_line(i: usize, n: usize, k: usize, lang: Lang) -> String {
    pezate_i18n::subst(
        t(lang, STEP_OF),
        &[
            ("i", &i.to_string()),
            ("n", &n.to_string()),
            ("k", &k.to_string()),
        ],
    )
}

/// Ask the questions of the command for `p` in line form, one by one:
/// whether every one was answered yes. Stops at the first other answer.
fn ask_each<D: Device>(lent: &mut Lent<D>, p: &Parts, lang: Lang) -> io::Result<bool> {
    if let Some(l) = &p.not_reviewed {
        signed::write_lines(lent, l)?;
        if !lent.confirm(t(lang, WHOLE_ASK)) {
            return Ok(false);
        }
    }
    let k = p.steps.len();
    for (n, (i, text)) in p.steps.iter().enumerate() {
        signed::write_lines(lent, &step_of_line(*i, n + 1, k, lang))?;
        signed::write_lines(lent, text.trim_start_matches('\n'))?;
        if !lent.confirm(t(lang, STEP_ASK)) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The second approval of `plan_id` on `term` (see the module).
pub fn second<D: Device, S: Seconder>(
    mut term: Term<D>,
    dec: &mut S,
    plan_id: &str,
    clock: Clock<'_>,
) -> io::Result<(Term<D>, Outcome)> {
    let Clock { lang, now, wall } = clock;
    let a = match dec.second_prepare(plan_id) {
        Ok(a) => a,
        Err(e) => return Ok((term, Outcome::Notice(signed::lines_of(&e)))),
    };
    let opened = now();
    let parts = dec.second_parts(&a).clone();
    if parts.steps.is_empty() && parts.not_reviewed.is_none() {
        return Ok((term, Outcome::Notice(vec![NOTHING_TO_CONFIRM.to_string()])));
    }
    let refused = || Outcome::Notice(vec!["refusing to continue: review_refused".to_string()]);
    let Some(screen) = screen_of(&parts, lang) else {
        return Ok((term, refused()));
    };
    let Some(review) = review_of(&screen, parts.check.clone()) else {
        return Ok((term, refused()));
    };
    let title = signed::plan_title(plan_id, lang);
    let read = match signed::read_to_end(&mut term, &review, &title, t(lang, KEYS_SECOND), lang)? {
        Read::Back => return Ok((term, Outcome::Back)),
        Read::Go(read) => read,
    };
    let old = |now: &mut dyn FnMut() -> std::time::Instant, dec: &S, a: &S::Second| {
        now().saturating_duration_since(opened) >= super::approve::OPEN_FOR || dec.second_too_old(a)
    };
    if old(now, dec, &a) {
        return Ok((term, signed::reopen(Reopen::TooOld, lang)));
    }
    if let Err(r) = dec.second_still(&a) {
        return Ok((term, signed::reopen(r, lang)));
    }
    let expired_line = || {
        pezate_i18n::subst(
            t(lang, signed::EXPIRED),
            &[("time", &ident(&parts.not_after))],
        )
    };
    let done = |lent: Lent<D>| -> io::Result<(Term<D>, Outcome)> {
        Ok((signed::finish(lent, lang)?, Outcome::Done { event: None }))
    };
    // From here the terminal is in line form: no key reader exists.
    let mut lent = term.hand_back()?;
    signed::write_lines(&mut lent, &parts.confirm)?;
    if let Err(e) = dec.second_can_ask() {
        signed::write_lines(&mut lent, &e)?;
        return done(lent);
    }
    if parts.other_required && parts.first_signer.as_deref() == Some(&parts.fingerprint) {
        signed::write_lines(&mut lent, t(lang, SAME_KEY))?;
        return done(lent);
    }
    if signed::expired(&parts.not_after, wall()) {
        signed::write_lines(&mut lent, &expired_line())?;
        return done(lent);
    }
    let all = ask_each(&mut lent, &parts, lang)?;
    let confirmed = match Confirm::new(&review, read, all) {
        Ok(c) if all && c.question() == QuestionKind::ApproveStage1 => c,
        _ => {
            // Not a rejection: the record is dropped with `a`, and no
            // answer is kept.
            let line = not_decided_line(&parts.not_after, lang);
            signed::write_lines(&mut lent, &line)?;
            return Ok((signed::finish(lent, lang)?, Outcome::Notice(vec![line])));
        }
    };
    // The time the answers took counts too.
    if old(now, dec, &a) {
        signed::write_lines(&mut lent, t(lang, signed::TOO_OLD))?;
        return done(lent);
    }
    if signed::expired(&parts.not_after, wall()) {
        signed::write_lines(&mut lent, &expired_line())?;
        return done(lent);
    }
    // The plan may have been rejected or replaced while the questions
    // were asked: it must still wait for its second approval, under the
    // same hash, right before the signature.
    if let Err(r) = dec.second_still(&a) {
        if let Outcome::Notice(lines) = signed::reopen(r, lang) {
            for l in &lines {
                signed::write_lines(&mut lent, l)?;
            }
        }
        return done(lent);
    }
    signed::write_lines(&mut lent, t(lang, signed::PASSPHRASE))?;
    match dec.second_sign_send(a, confirmed.check()) {
        Ok(report) => {
            signed::write_lines(&mut lent, &report)?;
            Ok((
                signed::finish(lent, lang)?,
                Outcome::Done {
                    event: Some(EV_SECOND),
                },
            ))
        }
        Err(e) => {
            if signed::refused_with(&e, "second_signer_must_differ") {
                signed::write_lines(&mut lent, t(lang, SAME_KEY))?;
            }
            signed::write_lines(&mut lent, &e)?;
            done(lent)
        }
    }
}

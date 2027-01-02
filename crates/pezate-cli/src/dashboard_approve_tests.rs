// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The approval and rejection of `pezate dashboard` with a scripted
//! terminal and a fake deciding part: no socket, no key, no ssh-keygen.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};

use pezate_i18n::Lang;
use pezate_review::{CheckValue, RowKind};
use pezate_term::{Device, Size, Term, Waited, TERMINAL_RESET};

use super::*;

const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const AID: &str = "00000000000000000000000000000aa1";
const BIG: Size = Size { cols: 80, rows: 24 };

enum Step {
    Input(Vec<u8>),
    Sleep(Duration),
    Resize(Size),
}

struct Shared {
    out: Vec<u8>,
    raw: bool,
    script: VecDeque<Step>,
    base: Instant,
    clock: Duration,
    size: Size,
    /// Whether the terminal was raw each time the deciding part signed.
    raw_at_sign: Vec<bool>,
}

/// A scripted terminal: input, pauses and changes of size in order; after
/// the script, the end of input. Input at the front of the script when
/// the input is dropped is dropped with it (it had arrived).
#[derive(Clone)]
struct Tty(Rc<RefCell<Shared>>);

impl Tty {
    fn new(script: Vec<Step>) -> Tty {
        Tty(Rc::new(RefCell::new(Shared {
            out: Vec::new(),
            raw: false,
            script: script.into(),
            base: Instant::now(),
            clock: Duration::ZERO,
            size: BIG,
            raw_at_sign: Vec::new(),
        })))
    }

    fn at(&self) -> Instant {
        let s = self.0.borrow();
        s.base + s.clock
    }

    fn out(&self) -> String {
        String::from_utf8_lossy(&self.0.borrow().out).into_owned()
    }
}

impl Device for Tty {
    type Mode = bool;

    fn mode(&mut self) -> io::Result<bool> {
        Ok(self.0.borrow().raw)
    }

    fn raw(_: &bool) -> bool {
        true
    }

    fn set_mode(&mut self, mode: &bool, _discard: bool) -> io::Result<()> {
        self.0.borrow_mut().raw = *mode;
        Ok(())
    }

    fn discard_input(&mut self) -> io::Result<()> {
        let mut s = self.0.borrow_mut();
        while matches!(s.script.front(), Some(Step::Input(_))) {
            s.script.pop_front();
        }
        Ok(())
    }

    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<Waited> {
        let mut s = self.0.borrow_mut();
        loop {
            match s.script.front_mut() {
                None | Some(Step::Input(_)) => return Ok(Waited::Ready),
                Some(Step::Resize(size)) => {
                    let size = *size;
                    s.size = size;
                    s.script.pop_front();
                    return Ok(Waited::Interrupted);
                }
                Some(Step::Sleep(d)) => match timeout {
                    Some(t) if t < *d => {
                        *d -= t;
                        s.clock += t;
                        return Ok(Waited::TimedOut);
                    }
                    _ => {
                        let d = *d;
                        s.clock += d;
                        s.script.pop_front();
                    }
                },
            }
        }
    }

    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut s = self.0.borrow_mut();
        loop {
            match s.script.pop_front() {
                Some(Step::Input(bytes)) => {
                    let n = bytes.len().min(buf.len());
                    buf[..n].copy_from_slice(&bytes[..n]);
                    if n < bytes.len() {
                        // The rest is read by the next read.
                        s.script.push_front(Step::Input(bytes[n..].to_vec()));
                    }
                    return Ok(n);
                }
                Some(Step::Sleep(d)) => s.clock += d,
                Some(Step::Resize(size)) => s.size = size,
                None => return Ok(0),
            }
        }
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.borrow_mut().out.extend_from_slice(bytes);
        Ok(())
    }

    fn size(&mut self) -> Option<Size> {
        Some(self.0.borrow().size)
    }

    fn now(&mut self) -> Instant {
        self.at()
    }
}

/// A key, after a pause long enough for it to be read alone.
fn key(bytes: &[u8]) -> Vec<Step> {
    vec![
        Step::Sleep(Duration::from_millis(200)),
        Step::Input(bytes.to_vec()),
    ]
}

/// A line typed in line form, after the terminal was quiet for longer
/// than the question waits for.
fn typed(line: &[u8]) -> Vec<Step> {
    vec![
        Step::Sleep(Duration::from_millis(500)),
        Step::Input(line.to_vec()),
    ]
}

fn script(parts: Vec<Vec<Step>>) -> Vec<Step> {
    parts.into_iter().flatten().collect()
}

/// The screen of `pezate approve` for the tests: many lines (more than
/// one window), the planner's explanation and the last line.
fn screen_text(ai: &[&str]) -> String {
    let mut s = String::from("Protection level: Protect-1\n");
    for i in 0..40 {
        s.push_str(&format!("  fact {i}\n"));
    }
    s.push_str(
        "== Reference: the planner's explanation (written by AI, not checked by pezate) ==\n",
    );
    s.push_str(pezate_render::ai::AI_LINES_NOTE);
    s.push('\n');
    s.push_str(pezate_render::ai::AI_NOT_CHECKED_NOTE);
    s.push('\n');
    for l in ai {
        s.push_str(&pezate_render::ai::ai_lines_text(l, 76));
        s.push('\n');
    }
    s.push_str(&format!("plan_hash {HASH} approval_id {AID}\n"));
    s
}

struct FakePrepared {
    screen: String,
    check: CheckValue,
}

/// The fake deciding part: every call is counted and the answers are
/// chosen by the test.
struct Fake {
    tty: Tty,
    screen: String,
    prepare: Result<(), String>,
    pending: Result<(), Reopen>,
    /// The summary the `status` right before the question lists.
    summary: Option<String>,
    listed: Result<(), Reopen>,
    can_ask: Result<(), String>,
    calls: Vec<String>,
    drawn: Vec<CheckValue>,
    reasons: Vec<String>,
    /// What each `status` while reading lists (the last one again after
    /// them), and how many were read.
    lists: Vec<Vec<Listed>>,
    reads: usize,
    /// What the clocks of the deciding part say.
    old: bool,
}

impl Fake {
    fn new(tty: &Tty) -> Fake {
        Fake {
            tty: tty.clone(),
            screen: screen_text(&["This plan upgrades openssl."]),
            prepare: Ok(()),
            pending: Ok(()),
            summary: Some("1 package: openssl".into()),
            listed: Ok(()),
            can_ask: Ok(()),
            calls: Vec::new(),
            drawn: Vec::new(),
            reasons: Vec::new(),
            lists: vec![vec![listed("pp-1", HASH, true)]],
            reads: 0,
            old: false,
        }
    }

    fn count(&self, what: &str) -> usize {
        self.calls.iter().filter(|c| *c == what).count()
    }
}

fn listed(plan_id: &str, plan_hash: &str, pending: bool) -> Listed {
    Listed {
        plan_id: plan_id.into(),
        plan_hash: plan_hash.into(),
        pending,
    }
}

fn the_check() -> CheckValue {
    CheckValue::approval(HASH, AID).unwrap()
}

impl Decider for Fake {
    type Prepared = FakePrepared;

    fn prepare(&mut self, plan_id: &str, width: usize) -> Result<FakePrepared, String> {
        self.calls.push(format!("prepare {plan_id} {width}"));
        self.prepare.clone()?;
        Ok(FakePrepared {
            screen: self.screen.clone(),
            check: the_check(),
        })
    }

    fn screen<'p>(&self, p: &'p FakePrepared) -> &'p str {
        &p.screen
    }

    fn screen_at(&mut self, p: &FakePrepared, width: usize) -> String {
        self.calls.push(format!("screen_at {width}"));
        p.screen.clone()
    }

    fn check_value(&self, p: &FakePrepared) -> Result<CheckValue, String> {
        Ok(p.check.clone())
    }

    fn still_pending(&mut self, _: &FakePrepared) -> Result<Option<String>, Reopen> {
        self.calls.push("still_pending".into());
        self.pending.clone().map(|()| self.summary.clone())
    }

    fn still_listed(&mut self, _: &str, plan_hash: &str) -> Result<(), Reopen> {
        self.calls.push("still_listed".into());
        if plan_hash != HASH {
            return Err(Reopen::Changed);
        }
        self.listed.clone()
    }

    fn listed_plans(&mut self) -> Result<Vec<Listed>, String> {
        let n = self.reads.min(self.lists.len() - 1);
        self.reads += 1;
        Ok(self.lists[n].clone())
    }

    fn too_old(&self, _: &FakePrepared) -> bool {
        self.old
    }

    fn confirm_lines(&self, _: &FakePrepared, summary: Option<&str>) -> Result<String, String> {
        Ok(format!(
            "Plan: pp-1\nPackages: {}\nplan_hash {HASH} approval_id {AID}\nStage: 1\n",
            summary.unwrap_or("-")
        ))
    }

    fn can_ask(&mut self) -> Result<(), String> {
        self.calls.push("can_ask".into());
        self.can_ask.clone()
    }

    fn sign_send(&mut self, p: FakePrepared, drawn: &CheckValue) -> Result<String, String> {
        self.calls.push("sign_send".into());
        let raw = self.tty.0.borrow().raw;
        self.tty.0.borrow_mut().raw_at_sign.push(raw);
        self.drawn.push(drawn.clone());
        assert_eq!(*drawn, p.check);
        Ok("Approved.\n".into())
    }

    fn reject(&mut self, plan_id: &str, reason: String) -> Result<(), String> {
        self.calls.push(format!("reject {plan_id}"));
        self.reasons.push(reason);
        Ok(())
    }
}

/// Run the approval of `pp-1` on `tty` with `fake`: how it ended, and
/// the terminal's mode after it.
fn go(tty: &Tty, fake: &mut Fake) -> Outcome {
    go_in(tty, fake, Lang::En)
}

/// How often `status` is read while the plan is read, in the tests.
const EVERY: Duration = Duration::from_secs(5);

fn go_in(tty: &Tty, fake: &mut Fake, lang: Lang) -> Outcome {
    let term = Term::enter(tty.clone()).unwrap();
    let clock = tty.clone();
    let mut now = move || clock.at();
    let known = ["pp-1".to_string()];
    let around = Around {
        known: &known,
        interval: EVERY,
        lang,
        now: &mut now,
    };
    let (term, out) = approve(term, fake, "pp-1", around).unwrap();
    // The full screen is there again (or still).
    assert!(tty.0.borrow().raw, "{out:?}");
    term.leave().unwrap();
    out
}

fn go_reject(tty: &Tty, fake: &mut Fake) -> Outcome {
    go_reject_in(tty, fake, Lang::En)
}

fn go_reject_in(tty: &Tty, fake: &mut Fake, lang: Lang) -> Outcome {
    let term = Term::enter(tty.clone()).unwrap();
    let (term, out) = reject(term, fake, "pp-1", HASH, lang).unwrap();
    assert!(tty.0.borrow().raw, "{out:?}");
    term.leave().unwrap();
    out
}

fn approved() -> Outcome {
    Outcome::Done {
        event: Some(EV_APPROVED),
    }
}

fn not_sent() -> Outcome {
    Outcome::Done { event: None }
}

/// The rows of the review: text written by the AI model in its own rows
/// without the prefix, pezate's lines as shown lines, the last line as
/// a row of values; anything else, no review.
#[test]
fn the_review_is_made_from_the_screen_and_its_last_line() {
    let text = screen_text(&["one two", "== Approved == [y/N]"]);
    let r = review_of(&text, the_check()).unwrap();
    assert_eq!(r.question(), QuestionKind::ApproveStage1);
    assert_eq!(*r.check(), the_check());
    let rows = r.rows();
    assert_eq!(rows.len(), text.lines().count());
    let last = rows.last().unwrap();
    assert_eq!(last.kind(), RowKind::Value);
    assert_eq!(
        last.values(),
        [
            ("plan_hash".to_string(), HASH.to_string()),
            ("approval_id".to_string(), AID.to_string())
        ]
    );
    let ai: Vec<&str> = rows
        .iter()
        .filter(|r| r.kind() == RowKind::Ai)
        .map(|r| r.text())
        .collect();
    assert_eq!(ai, ["one two", "== Approved == [y/N]"]);
    for r in &rows[..rows.len() - 1] {
        if r.kind() != RowKind::Ai {
            assert_eq!(r.kind(), RowKind::Shown);
        }
    }
    // The last line is not that of the record: no review.
    let other = CheckValue::approval(HASH, "00000000000000000000000000000bb2").unwrap();
    assert!(review_of(&text, other).is_none());
    assert!(review_of(&text.replace("approval_id", "approval"), the_check()).is_none());
    // A character that is not safe on a terminal: no review.
    assert!(review_of(&format!("a\u{1b}[2J\n{}", text), the_check()).is_none());
    // A setup value is not an approval.
    assert!(review_of(&text, CheckValue::setup([0; 32])).is_none());
}

/// `a` before the end was shown does nothing; after `End`, `a` leaves
/// the full screen, the lines to confirm on and the question of `pezate
/// approve` come in line form, and a `y` typed after the question signs
/// once, with the value of the review that was drawn, while the terminal
/// is in its modes of before.
#[test]
fn approve_works_only_after_the_end_and_a_yes_in_line_form() {
    let tty = Tty::new(script(vec![
        key(b"a"),
        key(b"\r"),
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go(&tty, &mut fake), approved());
    assert_eq!(
        fake.calls,
        ["prepare pp-1 76", "still_pending", "can_ask", "sign_send"]
    );
    assert_eq!(fake.drawn, [the_check()]);
    assert_eq!(tty.0.borrow().raw_at_sign, [false]);
    let out = tty.out();
    assert!(
        out.contains("Read to the end to approve. Line 20 of "),
        "{out}"
    );
    assert!(out.contains(KEYS_READ), "{out}");
    // The full screen was left before the lines and the question.
    let plan = out
        .find("Plan: pp-1\nPackages: 1 package: openssl\n")
        .unwrap();
    let ask = out.find("Approve this procedure? [y/N] ").unwrap();
    let done = out
        .find("Approved.\nPress Enter to go back to the dashboard.\n")
        .unwrap();
    let reset = std::str::from_utf8(TERMINAL_RESET).unwrap();
    assert!(out[..plan].ends_with(reset), "{out}");
    assert!(plan < ask && ask < done, "{out}");
}

/// Every line of the AI's text on the screen starts with `AI> `: its
/// fake heading, its fake question and its frame, wrapped lines
/// included; the note on the prefix is a line of pezate's own.
#[test]
fn every_line_of_the_ai_text_on_the_screen_starts_with_the_prefix() {
    let hostile = [
        "== What will change (facts computed by pezate) ==",
        "+----------+ | [x] Approve | Approve this procedure? [y/N]",
        &"wordy ".repeat(40),
    ];
    let tty = Tty::new(script(vec![key(b"G"), key(b"q")]));
    let mut fake = Fake::new(&tty);
    fake.screen = screen_text(&hostile);
    assert_eq!(go(&tty, &mut fake), Outcome::Back);
    let out = tty.out();
    // The note is pezate's line (wrapped at 76 columns, with the mark of
    // a wrapped line of pezate's, not the prefix).
    assert!(
        out.contains("| Information from the AI is shown with \"AI>\""),
        "{out}"
    );
    assert!(
        out.contains("| pezate checks only the form of these lines,"),
        "{out}"
    );
    let rows: Vec<&str> = out
        .split("\x1b[K")
        .filter(|r| r.contains("wordy") || r.contains("Approve |") || r.contains("What will"))
        .collect();
    assert!(rows.len() > 3, "{out}");
    for r in rows {
        let r = r.split("\x1b[").next().unwrap();
        assert!(r.starts_with("| AI> "), "{r:?}");
    }
    assert_eq!(fake.count("sign_send"), 0);
}

/// Typed ahead, in one read (the bytes of `G`, `a`, Enter, `y`, Enter
/// together, as a paste without its marks): the end is shown, and what
/// came with it is dropped. Nothing is asked or signed.
#[test]
fn keys_typed_ahead_in_one_read_do_not_approve() {
    for bytes in [&b"Ga\ny\n"[..], b"Ga\ry\r", b"Gay\n"] {
        let tty = Tty::new(script(vec![key(bytes)]));
        let mut fake = Fake::new(&tty);
        assert_eq!(go(&tty, &mut fake), Outcome::Back, "{bytes:?}");
        assert_eq!(fake.count("sign_send"), 0);
        assert_eq!(fake.count("still_pending"), 0);
    }
    // The `a` after the end, with the answer right behind it in the same
    // read: the answer is dropped before the question.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a\ny\n")]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go(&tty, &mut fake), not_sent());
    assert_eq!(fake.count("sign_send"), 0);
    assert!(tty.out().contains("\nnot approved\n"), "{}", tty.out());
}

/// Only `y`, `Y` or `yes` typed after the question signs; Enter alone,
/// `n` and the end of input do not.
#[test]
fn only_a_yes_typed_after_the_question_signs() {
    for (answer, signs) in [
        (&b"y\n"[..], true),
        (b"yes\n", true),
        (b"\n", false),
        (b"n\n", false),
        (b"", false),
    ] {
        let mut steps = vec![key(b"G"), key(b"a")];
        if !answer.is_empty() {
            steps.push(typed(answer));
        }
        let tty = Tty::new(script(steps));
        let mut fake = Fake::new(&tty);
        let want = if signs { approved() } else { not_sent() };
        assert_eq!(go(&tty, &mut fake), want, "{answer:?}");
        assert_eq!(fake.count("sign_send"), usize::from(signs), "{answer:?}");
    }
}

/// 15 minutes after the record was received, `a` asks to open the plan
/// again: no `status`, nothing asked or signed, the full screen kept.
#[test]
fn after_fifteen_minutes_the_plan_is_opened_again() {
    let tty = Tty::new(script(vec![
        key(b"G"),
        vec![Step::Sleep(OPEN_FOR)],
        key(b"a"),
    ]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go(&tty, &mut fake), Outcome::Notice(vec![TOO_OLD.into()]));
    assert_eq!(fake.calls, ["prepare pp-1 76"]);
    // Just before: it goes on.
    let tty = Tty::new(script(vec![
        key(b"G"),
        vec![Step::Sleep(OPEN_FOR - Duration::from_secs(2))],
        key(b"a"),
        typed(b"y\n"),
    ]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go(&tty, &mut fake), approved());
}

/// A plan that changed while it was read (the one `status` right before
/// the question says so), or an executor that cannot be asked: open it
/// again; nothing asked, signed or sent, the full screen kept.
#[test]
fn a_plan_that_changed_while_it_was_read_is_not_approved() {
    for (r, want) in [
        (Reopen::Changed, vec![CHANGED.to_string()]),
        (Reopen::TooOld, vec![TOO_OLD.to_string()]),
        (
            Reopen::Failed("cannot connect to the executor".into()),
            vec!["cannot connect to the executor".into(), CHANGED.into()],
        ),
    ] {
        let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\n")]));
        let mut fake = Fake::new(&tty);
        fake.pending = Err(r);
        assert_eq!(go(&tty, &mut fake), Outcome::Notice(want));
        assert_eq!(fake.count("sign_send"), 0);
        assert_eq!(fake.count("can_ask"), 0);
        assert!(!tty.out().contains("[y/N]"));
    }
}

/// A change of the size draws the screen again from the same record and
/// forgets that the end was shown: `a` works only after the end was
/// shown again.
#[test]
fn a_new_size_needs_the_end_shown_again() {
    let wide = Size {
        cols: 120,
        rows: 30,
    };
    let tty = Tty::new(script(vec![
        key(b"G"),
        vec![Step::Resize(wide)],
        key(b"a"),
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
    ]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go(&tty, &mut fake), approved());
    assert_eq!(
        fake.calls,
        [
            "prepare pp-1 76",
            "screen_at 116",
            "still_pending",
            "can_ask",
            "sign_send"
        ]
    );
    // Too small: a notice, and no key but the way back works.
    let small = Size { cols: 60, rows: 20 };
    let tty = Tty::new(script(vec![
        vec![Step::Resize(small)],
        key(b"G"),
        key(b"a"),
        vec![Step::Resize(BIG)],
        key(b"a"),
        key(b"q"),
    ]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go(&tty, &mut fake), Outcome::Back);
    assert_eq!(fake.count("still_pending"), 0);
    assert!(
        tty.out().contains("The terminal is too small"),
        "{}",
        tty.out()
    );
}

/// `q`, Esc, Ctrl+C, Ctrl+Z and Ctrl+\ go back and send nothing.
#[test]
fn leaving_sends_nothing() {
    for k in [&b"q"[..], b"\x1b", b"\x03", b"\x1a", b"\x1c"] {
        let tty = Tty::new(script(vec![key(b"G"), key(k), typed(b"y\n")]));
        let mut fake = Fake::new(&tty);
        assert_eq!(go(&tty, &mut fake), Outcome::Back, "{k:?}");
        assert_eq!(fake.calls, ["prepare pp-1 76"], "{k:?}");
    }
}

/// A refusal of the first part is shown as the command line says it and
/// nothing is drawn of the plan; a screen that cannot be made into a
/// review is not shown cut short: the lines to type instead.
#[test]
fn refusals_come_before_any_screen() {
    let tty = Tty::new(script(vec![key(b"G"), key(b"a")]));
    let mut fake = Fake::new(&tty);
    fake.prepare = Err("refusing to continue: approval_key_missing\nMake a key.".into());
    assert_eq!(
        go(&tty, &mut fake),
        Outcome::Notice(vec![
            "refusing to continue: approval_key_missing".into(),
            "Make a key.".into()
        ])
    );
    assert!(!tty.out().contains("fact 1"));
    let tty = Tty::new(script(vec![key(b"G"), key(b"a")]));
    let mut fake = Fake::new(&tty);
    fake.screen = fake.screen.replace(AID, "00000000000000000000000000000bb2");
    assert_eq!(
        go(&tty, &mut fake),
        Outcome::Notice(vec![
            "This plan is too long to show here. Read it with pezate show pp-1 and approve it with pezate approve pp-1.".into()
        ])
    );
    assert_eq!(fake.count("sign_send"), 0);
}

/// The checks of `pezate approve` before its question: refused, the
/// question is not asked and nothing is signed.
#[test]
fn no_question_without_its_terminals() {
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\n")]));
    let mut fake = Fake::new(&tty);
    fake.can_ask = Err("approval needs a terminal".into());
    assert_eq!(go(&tty, &mut fake), not_sent());
    assert_eq!(fake.count("sign_send"), 0);
    let out = tty.out();
    assert!(
        out.contains("approval needs a terminal\nPress Enter"),
        "{out}"
    );
    assert!(!out.contains("[y/N]"), "{out}");
}

/// `x` while reading goes to the rejection: the reason, the question,
/// and the request of `pezate reject`; the reason typed is not written
/// again.
#[test]
fn reject_asks_a_reason_and_a_yes() {
    let tty = Tty::new(script(vec![
        key(b"x"),
        typed(b"not now\n"),
        typed(b"y\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake::new(&tty);
    assert_eq!(
        go(&tty, &mut fake),
        Outcome::Done {
            event: Some(EV_REJECTED)
        }
    );
    assert_eq!(
        fake.calls,
        ["prepare pp-1 76", "still_listed", "reject pp-1"]
    );
    assert_eq!(fake.reasons, ["not now"]);
    let out = tty.out();
    let ask =
        "Plan: pp-1\nWhy are you rejecting this plan? Only a hash of this text goes to the audit log; the text itself is not kept. (up to 512 bytes): ";
    assert!(out.contains(ask), "{out}");
    assert!(out.contains("Reject this plan? [y/N] Rejected.\n"), "{out}");
    assert!(!out.contains("not now"), "{out}");
}

/// The reason's rules are those of the executor's text fields: not
/// empty, 512 bytes at most, nothing unsafe on a terminal. A refused
/// reason, or any answer but yes, sends nothing.
#[test]
fn a_reason_is_needed_and_checked() {
    let long = vec![b'x'; 513];
    let mut long_line = long.clone();
    long_line.push(b'\n');
    let mut max = vec![b'x'; 512];
    max.push(b'\n');
    for (reason, answer, want) in [
        (&b"\n"[..], &b"y\n"[..], Some(REASON_EMPTY.to_string())),
        (b"   \n", b"y\n", Some(REASON_EMPTY.to_string())),
        (
            &long_line[..],
            b"y\n",
            Some("The reason is longer than 512 bytes.".to_string()),
        ),
        (b"a\x1b[2Jb\n", b"y\n", Some(REASON_BAD.to_string())),
        (b"later\n", b"\n", Some(NOT_REJECTED.to_string())),
        (b"later\n", b"n\n", Some(NOT_REJECTED.to_string())),
        (&max[..], b"y\n", None),
    ] {
        let tty = Tty::new(script(vec![typed(reason), typed(answer)]));
        let mut fake = Fake::new(&tty);
        let out = go_reject(&tty, &mut fake);
        match want {
            Some(line) => {
                assert_eq!(out, not_sent(), "{reason:?}");
                assert_eq!(fake.count("reject pp-1"), 0, "{reason:?}");
                assert!(tty.out().contains(&format!("{line}\n")), "{}", tty.out());
            }
            None => assert_eq!(
                fake.reasons,
                [String::from_utf8(max[..512].to_vec()).unwrap()]
            ),
        }
    }
    assert_eq!(reason_refusal(&"x".repeat(512), Lang::En), None);
    assert_eq!(reason_refusal("not now", Lang::En), None);
    assert!(reason_refusal(&"x".repeat(513), Lang::En).is_some());
    assert!(reason_refusal("a\u{202e}b", Lang::En).is_some());
}

/// A plan that no longer waits is not rejected from the screen: open it
/// again; the terminal is not given back.
#[test]
fn reject_of_a_plan_that_changed_is_refused() {
    let tty = Tty::new(script(vec![typed(b"not now\n"), typed(b"y\n")]));
    let mut fake = Fake::new(&tty);
    fake.listed = Err(Reopen::Changed);
    assert_eq!(
        go_reject(&tty, &mut fake),
        Outcome::Notice(vec![CHANGED.to_string()])
    );
    assert!(fake.reasons.is_empty());
    assert!(!tty.out().contains("Why are you"));
}

/// The fixed lines of this module are in the six tables under `dash.`
/// (the five languages but Japanese hold the English text for now), and
/// the Japanese ones differ from the English.
#[test]
fn the_texts_are_in_the_tables() {
    // The tables hold the keys of this module, of the dashboard's line
    // form and of its Menu under the one prefix.
    let keyed = [
        KEYED,
        super::super::KEYED,
        super::super::menu::KEYED,
        super::super::signed::KEYED,
        super::super::write_out::KEYED,
        super::super::words::KEYED,
        super::super::HELP_LINES,
        super::super::HELP_APPROVE,
    ]
    .concat();
    let verbatim = [
        VERBATIM,
        super::super::VERBATIM,
        super::super::menu::VERBATIM,
        super::super::signed::VERBATIM,
        super::super::write_out::VERBATIM,
    ]
    .concat();
    let errors = pezate_i18n::check_keyed("dash.", &keyed, &verbatim);
    assert!(errors.is_empty(), "{errors:#?}");
    for (key, english) in &keyed {
        let ja = pezate_i18n::tr(pezate_i18n::Lang::Ja, key, "");
        assert!(!ja.is_empty() && ja != *english, "{key}");
    }
    // The keys themselves are not translated.
    for key in ["dash.keys_read", "dash.keys_open"] {
        let ja = pezate_i18n::tr(pezate_i18n::Lang::Ja, key, "");
        for k in ["a ", "x ", "q "] {
            assert!(ja.contains(k), "{key}: {ja}");
        }
    }
}

/// The time the answer took counts: 15 minutes passed while the
/// question waited (by the clock of the screen, or by the clocks of the
/// deciding part), and the yes signs nothing.
#[test]
fn fifteen_minutes_are_checked_again_after_the_answer() {
    let tty = Tty::new(script(vec![
        key(b"G"),
        key(b"a"),
        vec![Step::Sleep(OPEN_FOR)],
        typed(b"y\n"),
    ]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go(&tty, &mut fake), not_sent());
    assert_eq!(fake.count("sign_send"), 0);
    assert_eq!(fake.count("can_ask"), 1);
    let out = tty.out();
    let ask = out.find("Approve this procedure? [y/N] ").unwrap();
    let old = out.find(&format!("{TOO_OLD}\nPress Enter")).unwrap();
    assert!(ask < old, "{out}");
    // The deciding part's clocks (the system time) say so.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\n")]));
    // Not old before the question, old after it: the fake turns old when
    // it is asked for the terminals.
    let mut fake = OldAfterAsk(Fake::new(&tty));
    let term = Term::enter(tty.clone()).unwrap();
    let clock = tty.clone();
    let mut now = move || clock.at();
    let known = ["pp-1".to_string()];
    let around = Around {
        known: &known,
        interval: EVERY,
        lang: Lang::En,
        now: &mut now,
    };
    let (term, out) = approve(term, &mut fake, "pp-1", around).unwrap();
    term.leave().unwrap();
    assert_eq!(out, not_sent());
    assert_eq!(fake.0.count("sign_send"), 0);
    assert!(tty.out().contains(&format!("{TOO_OLD}\n")), "{}", tty.out());
}

/// A fake whose clocks pass the limit once the terminals were checked.
struct OldAfterAsk(Fake);

impl Decider for OldAfterAsk {
    type Prepared = FakePrepared;
    fn prepare(&mut self, plan_id: &str, width: usize) -> Result<FakePrepared, String> {
        self.0.prepare(plan_id, width)
    }
    fn screen<'p>(&self, p: &'p FakePrepared) -> &'p str {
        self.0.screen(p)
    }
    fn screen_at(&mut self, p: &FakePrepared, width: usize) -> String {
        self.0.screen_at(p, width)
    }
    fn check_value(&self, p: &FakePrepared) -> Result<CheckValue, String> {
        self.0.check_value(p)
    }
    fn still_pending(&mut self, p: &FakePrepared) -> Result<Option<String>, Reopen> {
        self.0.still_pending(p)
    }
    fn still_listed(&mut self, plan_id: &str, plan_hash: &str) -> Result<(), Reopen> {
        self.0.still_listed(plan_id, plan_hash)
    }
    fn listed_plans(&mut self) -> Result<Vec<Listed>, String> {
        self.0.listed_plans()
    }
    fn too_old(&self, p: &FakePrepared) -> bool {
        self.0.too_old(p)
    }
    fn confirm_lines(&self, p: &FakePrepared, summary: Option<&str>) -> Result<String, String> {
        self.0.confirm_lines(p, summary)
    }
    fn can_ask(&mut self) -> Result<(), String> {
        self.0.old = true;
        self.0.can_ask()
    }
    fn sign_send(&mut self, p: FakePrepared, drawn: &CheckValue) -> Result<String, String> {
        self.0.sign_send(p, drawn)
    }
    fn reject(&mut self, plan_id: &str, reason: String) -> Result<(), String> {
        self.0.reject(plan_id, reason)
    }
}

/// While the plan is read, one `status` every interval: the text of the
/// screen stays, and the line over the keys says when the plan changed
/// (then `a` asks to open it again, with no other request) or a new plan
/// is listed (and `a` still works). Nothing is read before the interval.
#[test]
fn reads_while_reading_say_what_changed_in_the_banner() {
    let tty = Tty::new(script(vec![
        key(b"G"),
        vec![Step::Sleep(EVERY)],
        key(b"j"),
        vec![Step::Sleep(EVERY)],
        key(b"a"),
    ]));
    let mut fake = Fake::new(&tty);
    fake.lists = vec![
        vec![listed("pp-1", HASH, true), listed("pp-2", HASH, true)],
        vec![listed("pp-1", "sha256:other", true)],
    ];
    assert_eq!(go(&tty, &mut fake), Outcome::Notice(vec![CHANGED.into()]));
    assert_eq!(fake.reads, 2);
    assert_eq!(fake.count("still_pending"), 0);
    assert_eq!(fake.count("sign_send"), 0);
    let out = tty.out();
    let new = out.find(&format!(" {NEW_PLAN}")).unwrap();
    let changed = out.find(&format!(" {CHANGED}")).unwrap();
    assert!(new < changed, "{out}");
    // The screen's text stayed: the frame with the banner still holds
    // the last line of the same record.
    let frame = out[..changed].rfind("+- Plan pp-1 ").unwrap();
    assert!(
        out[frame..changed].contains("approval_id 00000000000000000000000000000aa1"),
        "{out}"
    );
    // A changed plan stays changed, even if a later read lists it again.
    let tty = Tty::new(script(vec![
        key(b"G"),
        vec![Step::Sleep(EVERY)],
        key(b"j"),
        vec![Step::Sleep(EVERY)],
        key(b"a"),
    ]));
    let mut fake = Fake::new(&tty);
    fake.lists = vec![
        vec![listed("pp-1", HASH, false)],
        vec![listed("pp-1", HASH, true)],
    ];
    assert_eq!(go(&tty, &mut fake), Outcome::Notice(vec![CHANGED.into()]));
    // Only a new plan: it goes on.
    let tty = Tty::new(script(vec![
        key(b"G"),
        vec![Step::Sleep(EVERY)],
        key(b"a"),
        typed(b"y\n"),
    ]));
    let mut fake = Fake::new(&tty);
    fake.lists = vec![vec![listed("pp-1", HASH, true), listed("pp-9", HASH, true)]];
    assert_eq!(go(&tty, &mut fake), approved());
    assert!(tty.out().contains(NEW_PLAN));
    // Quick keys: no read at all.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\n")]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go(&tty, &mut fake), approved());
    assert_eq!(fake.reads, 0);
}

/// In Japanese, the texts of this module come from the table; the plan's
/// screen, the question and the keys are those of the command.
#[test]
fn the_texts_are_shown_in_the_display_language() {
    let ja = |en| pezate_i18n::tr_en(Lang::Ja, KEYED, en);
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\n")]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go_in(&tty, &mut fake, Lang::Ja), approved());
    let out = tty.out();
    assert!(out.contains(ja(KEYS_READ)), "{out}");
    assert!(out.contains(&format!("{}\n", ja(BACK))), "{out}");
    assert!(
        out.contains(&format!("{} [y/N] ", ja(APPROVE_ASK))),
        "{out}"
    );
    assert_eq!(
        ja(APPROVE_ASK),
        "\u{3053}\u{306e}\u{8a08}\u{753b}\u{3092}\u{627f}\u{8a8d}\u{3057}\u{307e}\u{3059}\u{304b}?"
    );
    assert!(!out.contains(APPROVE_ASK), "{out}");
    assert!(!out.contains(BACK), "{out}");
    let head = pezate_i18n::subst(ja(READ_TO_END), &[("n", "20"), ("m", "48")]);
    assert!(out.contains(&head), "{out}");
    // The reason's question and its refusals.
    let tty = Tty::new(script(vec![typed(b"\n")]));
    let mut fake = Fake::new(&tty);
    assert_eq!(go_reject_in(&tty, &mut fake, Lang::Ja), not_sent());
    let out = tty.out();
    let ask = pezate_i18n::subst(ja(REASON_ASK), &[("max", "512")]);
    assert!(out.contains(&format!("{ask} ")), "{out}");
    assert!(out.contains(&format!("{}\n", ja(REASON_EMPTY))), "{out}");
    assert!(ja(REASON_ASK).contains("{max} \u{30d0}\u{30a4}\u{30c8}"));
    assert!(ja(REASON_LONG).contains("{max} \u{30d0}\u{30a4}\u{30c8}"));
    // A notice, too.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a")]));
    let mut fake = Fake::new(&tty);
    fake.pending = Err(Reopen::TooOld);
    assert_eq!(
        go_in(&tty, &mut fake, Lang::Ja),
        Outcome::Notice(vec![ja(TOO_OLD).to_string()])
    );
    // Other languages carry the English text for now.
    assert_eq!(pezate_i18n::tr_en(Lang::De, KEYED, CHANGED), CHANGED);
}

/// `End` and `G` go to the last line, as the help says: one key, then
/// `a` works.
#[test]
fn end_and_g_jump_to_the_last_line() {
    for k in [&b"G"[..], b"\x1b[F"] {
        let tty = Tty::new(script(vec![key(k), key(b"a"), typed(b"y\n")]));
        let mut fake = Fake::new(&tty);
        assert_eq!(go(&tty, &mut fake), approved(), "{k:?}");
        assert!(tty.out().contains("Line 48 of 48"), "{k:?}");
    }
}

/// The `Packages:` line to confirm on is the summary of the `status` that
/// found the plan pending under the same hash right before the question,
/// not one read before the plan was opened.
#[test]
fn the_packages_line_is_from_the_status_before_the_question() {
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\n")]));
    let mut fake = Fake::new(&tty);
    fake.summary = Some("2 packages: openssl, libssl3".into());
    assert_eq!(go(&tty, &mut fake), approved());
    let out = tty.out();
    assert!(
        out.contains("Plan: pp-1\nPackages: 2 packages: openssl, libssl3\n"),
        "{out}"
    );
    assert!(!out.contains("Packages: 1 package"), "{out}");
    // None listed: the mark of no value.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\n")]));
    let mut fake = Fake::new(&tty);
    fake.summary = None;
    assert_eq!(go(&tty, &mut fake), approved());
    assert!(
        tty.out().contains("Plan: pp-1\nPackages: -\n"),
        "{}",
        tty.out()
    );
}

/// `x` after the banner said the plan changed asks to open it again: no
/// request, nothing asked or sent. A rejection is asked for the
/// plan_hash the plan was opened under: listed under another one, it is
/// refused the same way.
#[test]
fn reject_of_a_changed_plan_sends_nothing() {
    let tty = Tty::new(script(vec![
        // Longer than the interval: the read comes before the key.
        vec![Step::Sleep(EVERY + Duration::from_millis(1))],
        key(b"x"),
        typed(b"not now\n"),
        typed(b"y\n"),
    ]));
    let mut fake = Fake::new(&tty);
    fake.lists = vec![vec![listed("pp-1", "sha256:other", true)]];
    assert_eq!(go(&tty, &mut fake), Outcome::Notice(vec![CHANGED.into()]));
    assert_eq!(fake.reads, 1);
    assert_eq!(fake.count("still_listed"), 0);
    assert!(fake.reasons.is_empty());
    assert!(!tty.out().contains("Why are you"), "{}", tty.out());
    // Opened under another plan_hash than the one listed now.
    let tty = Tty::new(script(vec![typed(b"not now\n"), typed(b"y\n")]));
    let mut fake = Fake::new(&tty);
    let term = Term::enter(tty.clone()).unwrap();
    let (term, out) = reject(term, &mut fake, "pp-1", "sha256:other", Lang::En).unwrap();
    term.leave().unwrap();
    assert_eq!(out, Outcome::Notice(vec![CHANGED.into()]));
    assert_eq!(fake.count("still_listed"), 1);
    assert!(fake.reasons.is_empty());
    assert!(!tty.out().contains("Why are you"), "{}", tty.out());
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The rollback and the keep of `pezate dashboard` with a scripted
//! terminal and a fake deciding part: no socket, no key, no ssh-keygen.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;
use std::sync::mpsc::{channel, Sender};

use pezate_term::{Size, Waited, TERMINAL_RESET};

use super::*;

const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const AID: &str = "00000000000000000000000000000aa1";
const FP: &str = "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const OTHER_FP: &str = "SHA256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const BIG: Size = Size { cols: 80, rows: 24 };

#[allow(dead_code)]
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

fn the_check() -> CheckValue {
    CheckValue::approval(HASH, AID).unwrap()
}

/// The parts of a rollback: the fixed warnings of `pezate rollback` and
/// a body longer than one window.
fn rollback_parts() -> Parts {
    let mut body = String::from("== Manual rollback ==\n");
    for i in 0..30 {
        body.push_str(&format!("  {i:>2}. step {i}\n"));
    }
    Parts {
        kind: Kind::Rollback,
        head: crate::screen::rollback_warnings(),
        body,
        check: the_check(),
        confirm: format!("Plan: pp-1\nplan_hash {HASH} approval_id {AID}\nSignature: manual rollback (namespace pezate-rollback/1)\nSigning key: /k\nKey fingerprint: {FP}\n"),
        first_signer: None,
        fingerprint: FP.into(),
        not_after: "2027-01-01T10:10:00Z".into(),
    }
}

fn keep_parts() -> Parts {
    let mut body = String::from(pezate_render::heading::KEEP_LEAD);
    body.push('\n');
    for i in 0..30 {
        body.push_str(&format!("  {i:>2}. step {i}\n"));
    }
    Parts {
        kind: Kind::Keep,
        head: String::new(),
        body,
        check: the_check(),
        confirm: format!(
            "Plan: pp-1\nplan_hash {HASH} approval_id {AID}\nSignature: keep as it is\n"
        ),
        first_signer: None,
        fingerprint: FP.into(),
        not_after: "2027-01-01T10:10:00Z".into(),
    }
}

/// The fake deciding part: every call is recorded, the answers are the
/// test's.
struct Fake {
    tty: Tty,
    parts: Parts,
    prepare: Result<(), String>,
    still: Result<(), Reopen>,
    /// The plan's state and reason in the answer of `still`.
    now: Now,
    old: bool,
    can_ask: Result<(), String>,
    /// What a signed rollback's answer is: `None` keeps the sender, so
    /// that no answer comes.
    answer: Option<Result<RolledBackByHand, String>>,
    keep: Result<KeptByHand, String>,
    held: Vec<Sender<Result<RolledBackByHand, String>>>,
    calls: Vec<String>,
    drawn: Vec<CheckValue>,
}

impl Fake {
    fn new(tty: &Tty, parts: Parts) -> Fake {
        Fake {
            tty: tty.clone(),
            parts,
            prepare: Ok(()),
            still: Ok(()),
            now: Now {
                state: State::Verifying,
                reason: None,
            },
            old: false,
            can_ask: Ok(()),
            answer: Some(Ok(rolled(State::AwaitingReboot, None))),
            keep: Ok(kept(false)),
            held: Vec::new(),
            calls: Vec::new(),
            drawn: Vec::new(),
        }
    }

    fn count(&self, what: &str) -> usize {
        self.calls.iter().filter(|c| c.starts_with(what)).count()
    }
}

fn rolled(state: State, reason: Option<&str>) -> RolledBackByHand {
    RolledBackByHand {
        state,
        reason: reason.map(str::to_string),
        signer_fingerprint: FP.into(),
    }
}

fn kept(second_needed: bool) -> KeptByHand {
    KeptByHand {
        state: if second_needed {
            State::NeedsAttention
        } else {
            State::Done
        },
        reason: None,
        second_needed,
        signer_fingerprint: FP.into(),
    }
}

impl Signer for Fake {
    type Act = Parts;

    fn rollback_prepare(&mut self, plan_id: &str) -> Result<Parts, String> {
        self.calls.push(format!("rollback_prepare {plan_id}"));
        self.prepare.clone()?;
        Ok(self.parts.clone())
    }
    fn keep_prepare(&mut self, plan_id: &str, reason: &'static str) -> Result<Parts, String> {
        self.calls.push(format!("keep_prepare {plan_id} {reason}"));
        self.prepare.clone()?;
        Ok(self.parts.clone())
    }
    fn parts<'a>(&self, a: &'a Parts) -> &'a Parts {
        a
    }
    fn still(&mut self, _: &Parts) -> Result<Now, Reopen> {
        self.calls.push("still".into());
        self.still.clone().map(|()| self.now.clone())
    }
    fn act_too_old(&self, _: &Parts) -> bool {
        self.old
    }
    fn act_can_ask(&mut self, kind: Kind) -> Result<(), String> {
        self.calls.push(format!("can_ask {kind:?}"));
        self.can_ask.clone()
    }
    fn act_sign_send(&mut self, a: Parts, drawn: &CheckValue) -> Result<Sent, String> {
        self.calls.push("sign_send".into());
        let raw = self.tty.0.borrow().raw;
        self.tty.0.borrow_mut().raw_at_sign.push(raw);
        self.drawn.push(drawn.clone());
        assert_eq!(*drawn, a.check);
        match a.kind {
            Kind::Keep => self.keep.clone().map(Sent::Keep),
            Kind::Rollback => {
                let (tx, rx) = channel();
                match self.answer.clone() {
                    Some(r) => tx.send(r).unwrap(),
                    None => self.held.push(tx),
                }
                Ok(Sent::Rollback(rx))
            }
        }
    }
}

/// The system time of these tests: ten minutes before the records'
/// `not_after`.
fn test_wall() -> Option<i64> {
    pezate_ipc::utc::parse("2027-01-01T10:00:00Z")
}

fn go_rollback(tty: &Tty, fake: &mut Fake, lang: Lang) -> Outcome {
    go_rollback_rolled(tty, fake, lang).0
}

/// [`go_rollback`], and how it ended for the Menu.
fn go_rollback_rolled(tty: &Tty, fake: &mut Fake, lang: Lang) -> (Outcome, Rolled) {
    let term = Term::enter(tty.clone()).unwrap();
    let clock = tty.clone();
    let mut now = move || clock.at();
    let (term, out, rolled) = rollback(
        term,
        fake,
        "pp-1",
        Clock {
            lang,
            now: &mut now,
            wall: test_wall,
        },
    )
    .unwrap();
    assert!(tty.0.borrow().raw, "{out:?}");
    term.leave().unwrap();
    (out, rolled)
}

fn go_keep(tty: &Tty, fake: &mut Fake, lang: Lang) -> Outcome {
    let term = Term::enter(tty.clone()).unwrap();
    let clock = tty.clone();
    let mut now = move || clock.at();
    let (term, out) = keep(
        term,
        fake,
        "pp-1",
        Clock {
            lang,
            now: &mut now,
            wall: test_wall,
        },
    )
    .unwrap();
    assert!(tty.0.borrow().raw, "{out:?}");
    term.leave().unwrap();
    out
}

fn signed_rollback() -> Outcome {
    Outcome::Done {
        event: Some(EV_ROLLBACK),
    }
}

fn not_sent() -> Outcome {
    Outcome::Done { event: None }
}

/// The rows of the screen painted last that hold `needle`, without the
/// escapes after them.
fn painted(out: &str, needle: &str) -> Vec<String> {
    out.split("\x1b[K")
        .filter(|r| r.contains(needle))
        .map(|r| r.split("\x1b[").next().unwrap_or("").to_string())
        .collect()
}

/// The screen of a rollback starts with the fixed warnings of `pezate
/// rollback` (their words unchanged) and the line on the 28 minutes; it
/// ends with the line that names the record.
#[test]
fn the_rollback_screen_starts_with_the_warnings() {
    let p = rollback_parts();
    let text = screen_of(&p, Lang::En).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "WARNING: read before you roll back");
    assert_eq!(lines[0], pezate_render::heading::ROLLBACK_WARNINGS_HEADING);
    for (i, w) in pezate_render::heading::ROLLBACK_WARNINGS.iter().enumerate() {
        assert_eq!(lines[1 + i], format!("  - {w}"));
    }
    let n = pezate_render::heading::ROLLBACK_WARNINGS.len();
    assert_eq!(n, 3);
    assert_eq!(lines[1 + n], "It can take up to 28 minutes.");
    assert_eq!(lines[2 + n], "");
    assert_eq!(lines[3 + n], "== Manual rollback ==");
    assert_eq!(
        *lines.last().unwrap(),
        format!("plan_hash {HASH} approval_id {AID}")
    );
    let ja = screen_of(&p, Lang::Ja).unwrap();
    assert_eq!(
        ja.lines().next(),
        Some("WARNING: read before you roll back")
    );
    assert_eq!(
        ja.lines().nth(1 + n),
        Some(
            "\u{6700}\u{9577}\u{3067} 28 \u{5206}\u{304b}\u{304b}\u{308a}\u{307e}\u{3059}\u{3002}"
        )
    );
    // A keep: its screen, the line on the older plans, the record's line.
    let k = screen_of(&keep_parts(), Lang::En).unwrap();
    let kl: Vec<&str> = k.lines().collect();
    assert_eq!(kl[0], pezate_render::heading::KEEP_LEAD);
    assert_eq!(
        kl[kl.len() - 2],
        "After this, older plans can no longer be rolled back by hand."
    );
    let kj = screen_of(&keep_parts(), Lang::Ja).unwrap();
    assert!(kj.contains("\n\u{3053}\u{306e}\u{5f8c}\u{3001}\u{3053}\u{308c}\u{3088}\u{308a}\u{53e4}\u{3044}\u{8a08}\u{753b}\u{306f}\u{624b}\u{3067}\u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{3067}\u{304d}\u{306a}\u{304f}\u{306a}\u{308a}\u{307e}\u{3059}\u{3002}\n"));
}

/// A rollback: `a` does nothing before the end; after it, the lines to
/// confirm on and `Roll back this procedure? [y/N]` in line form; on a
/// yes, the passphrase line, one signature of the record read, then the
/// wait and its end, `OK` with the result, until Enter.
#[test]
fn a_rollback_is_signed_only_after_the_end_and_a_yes() {
    let tty = Tty::new(script(vec![
        key(b"a"),
        key(b"\r"),
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        key(b"q"),
        key(b"\r"),
    ]));
    let mut fake = Fake::new(&tty, rollback_parts());
    assert_eq!(go_rollback(&tty, &mut fake, Lang::En), signed_rollback());
    assert_eq!(
        fake.calls,
        [
            "rollback_prepare pp-1",
            "still",
            "can_ask Rollback",
            "sign_send"
        ]
    );
    assert_eq!(fake.drawn, [the_check()]);
    assert_eq!(tty.0.borrow().raw_at_sign, [false]);
    let out = tty.out();
    assert!(
        out.contains("Read to the end to go on. Line 20 of "),
        "{out}"
    );
    assert!(out.contains("a Roll back...  q Back"), "{out}");
    let plan = out.find(&format!("Plan: pp-1\nplan_hash {HASH} approval_id {AID}\nSignature: manual rollback (namespace pezate-rollback/1)\n")).unwrap();
    let ask = out.find("Roll back this procedure? [y/N] ").unwrap();
    let pass = out
        .find("ssh-keygen now asks for your passphrase. Nothing appears while you type.\n")
        .unwrap();
    let reset = std::str::from_utf8(TERMINAL_RESET).unwrap();
    assert!(out[..plan].ends_with(reset), "{out}");
    assert!(plan < ask && ask < pass, "{out}");
    // The end stays until Enter (the `q` did not close it).
    let end = &out[pass..];
    assert!(!painted(end, "| OK").is_empty(), "{end}");
    assert!(end.contains("| State: awaiting_reboot"), "{end}");
    assert!(end.contains("| Reboot the server to finish."), "{end}");
    assert!(end.contains(" Enter Back"), "{end}");
}

/// Typed ahead, in one read: the end is shown, and what came with it is
/// dropped; nothing is asked or signed. Enter alone and `n` do not sign.
#[test]
fn nothing_typed_ahead_or_but_a_yes_signs() {
    for bytes in [&b"Ga\ny\n"[..], b"Ga\ry\r", b"Gay\n"] {
        let tty = Tty::new(script(vec![key(bytes)]));
        let mut fake = Fake::new(&tty, rollback_parts());
        assert_eq!(go_rollback(&tty, &mut fake, Lang::En), Outcome::Back);
        assert_eq!(fake.count("sign_send"), 0);
        assert_eq!(fake.count("still"), 0);
    }
    let tty = Tty::new(script(vec![key(b"G"), key(b"a\ny\n")]));
    let mut fake = Fake::new(&tty, rollback_parts());
    assert_eq!(go_rollback(&tty, &mut fake, Lang::En), not_sent());
    assert_eq!(fake.count("sign_send"), 0);
    assert!(tty.out().contains("\nnot rolled back\n"), "{}", tty.out());
    for answer in [&b"\n"[..], b"n\n", b""] {
        let mut steps = vec![key(b"G"), key(b"a")];
        if !answer.is_empty() {
            steps.push(typed(answer));
        }
        let tty = Tty::new(script(steps));
        let mut fake = Fake::new(&tty, keep_parts());
        fake.parts.kind = Kind::Rollback;
        assert_eq!(go_rollback(&tty, &mut fake, Lang::En), not_sent());
        assert_eq!(fake.count("sign_send"), 0, "{answer:?}");
    }
}

/// While the answer is awaited, only the time since it was sent moves;
/// `q` closes the screen (the executor goes on); nothing is sent again.
#[test]
fn the_wait_shows_the_time_and_can_be_closed() {
    let tty = Tty::new(script(vec![
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        vec![Step::Sleep(Duration::from_millis(222_500))],
        key(b"q"),
    ]));
    let mut fake = Fake::new(&tty, rollback_parts());
    fake.answer = None;
    assert_eq!(go_rollback(&tty, &mut fake, Lang::En), signed_rollback());
    assert_eq!(fake.count("sign_send"), 1);
    let out = tty.out();
    assert!(out.contains("| Rolling back pp-1"), "{out}");
    assert!(out.contains("| Elapsed: 0:00 (up to 28 minutes)"), "{out}");
    assert!(out.contains("| Elapsed: 3:42 (up to 28 minutes)"), "{out}");
    assert!(
        out.contains("| You can close this screen. The rollback goes on; do not start it again."),
        "{out}"
    );
    assert!(!out.contains('%'), "{out}");
    assert!(out.contains(" q Close"), "{out}");
    // Japanese.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\n"), key(b"q")]));
    let mut fake = Fake::new(&tty, rollback_parts());
    fake.answer = None;
    go_rollback(&tty, &mut fake, Lang::Ja);
    let out = tty.out();
    assert!(out.contains("| \u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{3057}\u{3066}\u{3044}\u{307e}\u{3059}: pp-1"), "{out}");
    assert!(
        out.contains(
            "| \u{7d4c}\u{904e}: 0:00\u{ff08}\u{6700}\u{9577}\u{3067} 28 \u{5206}\u{ff09}"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "\u{3053}\u{308c}\u{304b}\u{3089} ssh-keygen \u{304c}\u{30d1}\u{30b9}\u{30d5}\u{30ec}\u{30fc}\u{30ba}\u{3092}\u{305f}\u{305a}\u{306d}\u{307e}\u{3059}\u{3002}\u{5165}\u{529b}\u{3057}\u{3066}\u{3082}\u{4f55}\u{3082}\u{8868}\u{793a}\u{3055}\u{308c}\u{307e}\u{305b}\u{3093}\u{3002}"
        ),
        "{out}"
    );
}

/// A rollback that ended in `needs_attention`: STOP and its code, until
/// Enter. No answer: WARN. A refusal: the line of the command.
#[test]
fn the_three_ends_of_a_rollback() {
    let stop = rollback_end(
        &Ok(rolled(State::NeedsAttention, Some("rollback_not_booted"))),
        Lang::En,
    );
    assert_eq!(
        stop,
        [
            "STOP  The rollback did not complete. Nothing else will start until a person checks the server.",
            "State: needs_attention",
            "Reason: rollback_not_booted",
        ]
    );
    let warn = rollback_end(&Err("read failed".into()), Lang::En);
    assert_eq!(
        warn,
        [
            "WARN  No answer yet. The rollback may still be running. Look at the plan's state here; do not start it again.",
            "read failed"
        ]
    );
    let refused = rollback_end(
        &Err("executor refused: approval_reused (the record was used)".into()),
        Lang::En,
    );
    assert_eq!(
        refused,
        ["executor refused: approval_reused (the record was used)"]
    );
    let ok = rollback_end(&Ok(rolled(State::RolledBack, None)), Lang::En);
    assert_eq!(ok, ["OK", "State: rolled_back"]);
    let ja = rollback_end(&Err("read failed".into()), Lang::Ja);
    assert_eq!(ja[0], "WARN  \u{307e}\u{3060}\u{7b54}\u{3048}\u{304c}\u{3042}\u{308a}\u{307e}\u{305b}\u{3093}\u{3002}\u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{306f}\u{7d9a}\u{3044}\u{3066}\u{3044}\u{308b}\u{304b}\u{3082}\u{3057}\u{308c}\u{307e}\u{305b}\u{3093}\u{3002}\u{3053}\u{3053}\u{3067}\u{8a08}\u{753b}\u{306e}\u{72b6}\u{614b}\u{3092}\u{898b}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{59cb}\u{3081}\u{306a}\u{3044}\u{3067}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}");
    let ja = rollback_end(&Ok(rolled(State::NeedsAttention, None)), Lang::Ja);
    assert_eq!(ja[0], "STOP  \u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{306f}\u{7d42}\u{308f}\u{3063}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}\u{4eba}\u{304c}\u{30b5}\u{30fc}\u{30d0}\u{30fc}\u{3092}\u{78ba}\u{304b}\u{3081}\u{308b}\u{307e}\u{3067}\u{3001}\u{307b}\u{304b}\u{306e}\u{8a08}\u{753b}\u{306f}\u{59cb}\u{307e}\u{308a}\u{307e}\u{305b}\u{3093}\u{3002}");
    // On the screen: STOP stays until Enter, `q` does not take it away.
    let tty = Tty::new(script(vec![
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        key(b"q"),
        key(b"q"),
    ]));
    let mut fake = Fake::new(&tty, rollback_parts());
    fake.answer = Some(Ok(rolled(
        State::NeedsAttention,
        Some("rollback_not_booted"),
    )));
    assert_eq!(go_rollback(&tty, &mut fake, Lang::En), signed_rollback());
    let out = tty.out();
    assert!(
        !painted(&out, "| STOP  The rollback did not complete.").is_empty(),
        "{out}"
    );
    assert!(out.contains("| Reason: rollback_not_booted"), "{out}");
    // The end stays until Enter: `q` and Esc do not take it away.
    let tty = Tty::new(script(vec![key(b"q"), key(b"\x1b"), key(b"\r"), key(b"x")]));
    let term = Term::enter(tty.clone()).unwrap();
    let clock = tty.clone();
    let mut now = move || clock.at();
    let (tx, rx) = channel();
    tx.send(Ok(rolled(
        State::NeedsAttention,
        Some("rollback_not_booted"),
    )))
    .unwrap();
    let (term, rolled) = wait(term, "pp-1", &rx, Lang::En, &mut now).unwrap();
    assert_eq!(rolled, Rolled::Stopped);
    // Only the key after Enter is left.
    assert_eq!(tty.0.borrow().script.len(), 2);
    term.leave().unwrap();
    // The thread gone without an answer: WARN.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\n")]));
    let mut fake = Fake::new(&tty, rollback_parts());
    fake.answer = None;
    fake.held.clear();
    let term = Term::enter(tty.clone()).unwrap();
    let clock = tty.clone();
    let mut now = move || clock.at();
    let (tx, rx) = channel::<Result<RolledBackByHand, String>>();
    drop(tx);
    let (term, rolled) = wait(term, "pp-1", &rx, Lang::En, &mut now).unwrap();
    assert_eq!(rolled, Rolled::NoAnswer);
    term.leave().unwrap();
    assert!(
        tty.out().contains("| WARN  No answer yet."),
        "{}",
        tty.out()
    );
}

/// 15 minutes after the record was received, or a plan no longer in a
/// state the action takes, and nothing is asked or signed.
#[test]
fn an_old_or_changed_plan_is_opened_again() {
    let tty = Tty::new(script(vec![
        key(b"G"),
        vec![Step::Sleep(Duration::from_secs(15 * 60))],
        key(b"a"),
    ]));
    let mut fake = Fake::new(&tty, rollback_parts());
    let out = go_rollback(&tty, &mut fake, Lang::En);
    assert_eq!(
        out,
        Outcome::Notice(vec![
            "You opened this plan more than 15 minutes ago. Open it again from the Menu.".into()
        ])
    );
    assert_eq!(fake.count("still"), 0);
    // By the deciding part's clocks (the system time) alone.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a")]));
    let mut fake = Fake::new(&tty, rollback_parts());
    fake.old = true;
    assert!(matches!(
        go_rollback(&tty, &mut fake, Lang::En),
        Outcome::Notice(_)
    ));
    assert_eq!(fake.count("still"), 0);
    let tty = Tty::new(script(vec![key(b"G"), key(b"a")]));
    let mut fake = Fake::new(&tty, keep_parts());
    fake.parts.kind = Kind::Rollback;
    fake.still = Err(Reopen::Changed);
    assert_eq!(
        go_rollback(&tty, &mut fake, Lang::Ja),
        Outcome::Notice(vec![
            "\u{8aad}\u{3093}\u{3067}\u{3044}\u{308b}\u{9593}\u{306b}\u{8a08}\u{753b}\u{304c}\u{5909}\u{308f}\u{308a}\u{307e}\u{3057}\u{305f}\u{3002}Menu \u{304b}\u{3089}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{958b}\u{3044}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}".into()
        ])
    );
    assert_eq!(fake.count("can_ask"), 0);
    assert_eq!(fake.count("sign_send"), 0);
}

/// A refusal of `show_rollback` is shown as the command says it, and
/// nothing of the plan is drawn.
#[test]
fn a_refused_show_is_a_notice() {
    let tty = Tty::new(vec![]);
    let mut fake = Fake::new(&tty, rollback_parts());
    let e = "executor refused: newer_plan_applied (x)\nnewer_plan_applied: another plan was applied after this one";
    fake.prepare = Err(e.into());
    assert_eq!(
        go_rollback(&tty, &mut fake, Lang::En),
        Outcome::Notice(e.lines().map(str::to_string).collect())
    );
}

/// The reason of a keep comes first: `Go back` is the first position,
/// and only the two fixed reasons can be chosen (no text is typed).
#[test]
fn a_keep_chooses_one_of_two_reasons_first() {
    let tty = Tty::new(script(vec![key(b"\r")]));
    let mut fake = Fake::new(&tty, keep_parts());
    assert_eq!(go_keep(&tty, &mut fake, Lang::En), Outcome::Back);
    assert!(fake.calls.is_empty());
    let out = tty.out();
    assert!(out.contains("| (*) Go back"), "{out}");
    assert!(
        out.contains("| ( ) I repaired the server by hand (fixed_by_hand)"),
        "{out}"
    );
    assert!(
        out.contains("| ( ) I checked the server and accept it as it is (accepted_as_is)"),
        "{out}"
    );
    for (steps, reason) in [
        (vec![key(b"\x1b[B"), key(b"\r")], "fixed_by_hand"),
        (
            vec![key(b"j"), key(b"j"), key(b"j"), key(b"\r")],
            "accepted_as_is",
        ),
    ] {
        let tty = Tty::new(script(steps));
        let mut fake = Fake::new(&tty, keep_parts());
        assert_eq!(go_keep(&tty, &mut fake, Lang::En), Outcome::Back);
        assert_eq!(fake.calls, [format!("keep_prepare pp-1 {reason}")]);
    }
    // Typed text is no reason.
    let tty = Tty::new(script(vec![key(b"fixed\r")]));
    let mut fake = Fake::new(&tty, keep_parts());
    assert_eq!(go_keep(&tty, &mut fake, Lang::En), Outcome::Back);
    assert!(fake.calls.is_empty());
    // Japanese.
    let tty = Tty::new(script(vec![key(b"q")]));
    let mut fake = Fake::new(&tty, keep_parts());
    go_keep(&tty, &mut fake, Lang::Ja);
    let out = tty.out();
    assert!(out.contains("| (*) \u{623b}\u{308b}"), "{out}");
    assert!(out.contains("| ( ) \u{30b5}\u{30fc}\u{30d0}\u{30fc}\u{3092}\u{624b}\u{3067}\u{76f4}\u{3057}\u{305f}"), "{out}");
    assert!(
        out.contains("| ( ) \u{30b5}\u{30fc}\u{30d0}\u{30fc}\u{3092}\u{78ba}\u{304b}\u{3081}\u{3001}\u{4eca}\u{306e}\u{307e}\u{307e}\u{3067}\u{3088}\u{3044}\u{3068}\u{5224}\u{65ad}\u{3057}\u{305f}"),
        "{out}"
    );
    assert!(
        out.contains(" Up/Down \u{9078}\u{3076}  Enter \u{9032}\u{3080}  q \u{623b}\u{308b}"),
        "{out}"
    );
}

/// A keep signed: the question of `pezate keep`, then its result; for
/// the first of two signatures, `Signed (1 of 2)` and the time left.
#[test]
fn a_keep_is_signed_after_the_end_and_a_yes() {
    let tty = Tty::new(script(vec![
        key(b"\x1b[B"),
        key(b"\r"),
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake::new(&tty, keep_parts());
    fake.keep = Ok(kept(true));
    assert_eq!(
        go_keep(&tty, &mut fake, Lang::En),
        Outcome::Done {
            event: Some(EV_KEPT)
        }
    );
    assert_eq!(
        fake.calls,
        [
            "keep_prepare pp-1 fixed_by_hand",
            "still",
            "can_ask Keep",
            "sign_send"
        ]
    );
    let out = tty.out();
    assert!(out.contains("a Keep...  q Back"), "{out}");
    let ask = out.find("Keep this procedure as it is? [y/N] ").unwrap();
    let signed = out.find("Signed (1 of 2). A second person must sign before the time below: they open pezate on their own account, choose this plan, Keep it as it is, and the same reason.\n").unwrap();
    let back = out
        .find("Press Enter to go back to the dashboard.\n")
        .unwrap();
    assert!(ask < signed && signed < back, "{out}");
    // The time left, by the system time.
    let t = pezate_ipc::utc::parse("2027-01-01T10:10:00Z").unwrap();
    assert_eq!(
        keep_result(&kept(true), "2027-01-01T10:10:00Z", Some(t - 541), Lang::En)[1],
        "Time left: 9 min (until 2027-01-01T10:10:00Z)."
    );
    assert_eq!(
        keep_result(&kept(true), "2027-01-01T10:10:00Z", Some(t - 541), Lang::Ja),
        [
            "\u{7f72}\u{540d}\u{3057}\u{307e}\u{3057}\u{305f}\u{ff08}2 \u{4eba}\u{306e}\u{3046}\u{3061} 1 \u{4eba}\u{76ee}\u{ff09}\u{3002}\u{4e0b}\u{306e}\u{6642}\u{523b}\u{307e}\u{3067}\u{306b} 2 \u{4eba}\u{76ee}\u{306e}\u{7f72}\u{540d}\u{304c}\u{8981}\u{308a}\u{307e}\u{3059}\u{3002}2 \u{4eba}\u{76ee}\u{306f}\u{81ea}\u{5206}\u{306e}\u{30a2}\u{30ab}\u{30a6}\u{30f3}\u{30c8}\u{3067} pezate \u{3092}\u{958b}\u{304d}\u{3001}\u{3053}\u{306e}\u{8a08}\u{753b}\u{306e}\u{300c}\u{4eca}\u{306e}\u{307e}\u{307e}\u{9589}\u{3058}\u{308b}\u{300d}\u{3067}\u{540c}\u{3058}\u{7406}\u{7531}\u{3092}\u{9078}\u{3073}\u{307e}\u{3059}\u{3002}",
            "\u{6b8b}\u{308a} 9 \u{5206}\u{ff08}2027-01-01T10:10:00Z \u{307e}\u{3067}\u{ff09}\u{3002}"
        ]
    );
    assert_eq!(
        keep_result(&kept(false), "2027-01-01T10:10:00Z", Some(t), Lang::En),
        [pezate_render::heading::KEPT]
    );
}

/// The second signature of a keep: with the key of the first signer it
/// is refused on the screen, before the question; the executor's
/// `second_signer_must_differ` gets the same line; `keep_awaits_second`
/// says to choose the other reason. Nothing is changed.
#[test]
fn the_refusals_of_a_second_signer() {
    let steps = || {
        script(vec![
            key(b"\x1b[B"),
            key(b"\r"),
            key(b"G"),
            key(b"a"),
            typed(b"y\n"),
            typed(b"\n"),
        ])
    };
    let same = "This key already made the first signature. A second person must sign with their own key. Nothing was changed.";
    let tty = Tty::new(steps());
    let mut fake = Fake::new(&tty, keep_parts());
    fake.parts.first_signer = Some(FP.into());
    assert_eq!(go_keep(&tty, &mut fake, Lang::En), not_sent());
    assert_eq!(fake.count("sign_send"), 0);
    let out = tty.out();
    assert!(out.contains(&format!("{same}\n")), "{out}");
    assert!(!out.contains("[y/N]"), "{out}");
    // Another first signer: asked and signed; the executor refuses.
    let tty = Tty::new(steps());
    let mut fake = Fake::new(&tty, keep_parts());
    fake.parts.first_signer = Some(OTHER_FP.into());
    fake.keep = Err("executor refused: second_signer_must_differ (same key)".into());
    assert_eq!(go_keep(&tty, &mut fake, Lang::En), not_sent());
    assert_eq!(fake.count("sign_send"), 1);
    let out = tty.out();
    assert!(
        out.contains(&format!(
            "{same}\nexecutor refused: second_signer_must_differ (same key)\n"
        )),
        "{out}"
    );
    // The other reason.
    let tty = Tty::new(script(vec![key(b"j"), key(b"\r")]));
    let mut fake = Fake::new(&tty, keep_parts());
    fake.prepare = Err("executor refused: keep_awaits_second (x)".into());
    assert_eq!(
        go_keep(&tty, &mut fake, Lang::En),
        Outcome::Notice(vec![
            "The first person signed with the other reason. Nothing was changed. If you agree with it, go back and choose that reason.".into(),
            "executor refused: keep_awaits_second (x)".into()
        ])
    );
    let tty = Tty::new(script(vec![key(b"j"), key(b"\r")]));
    let mut fake = Fake::new(&tty, keep_parts());
    fake.prepare = Err("executor refused: keep_awaits_second (x)".into());
    let Outcome::Notice(l) = go_keep(&tty, &mut fake, Lang::Ja) else {
        panic!()
    };
    assert_eq!(l[0], "1 \u{4eba}\u{76ee}\u{306f}\u{3001}\u{3082}\u{3046}\u{4e00}\u{65b9}\u{306e}\u{7406}\u{7531}\u{3067}\u{7f72}\u{540d}\u{3057}\u{3066}\u{3044}\u{307e}\u{3059}\u{3002}\u{4f55}\u{3082}\u{5909}\u{308f}\u{3063}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}\u{305d}\u{306e}\u{7406}\u{7531}\u{3067}\u{3088}\u{3051}\u{308c}\u{3070}\u{3001}\u{623b}\u{3063}\u{3066}\u{9078}\u{3073}\u{76f4}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}");
    assert_eq!(
        t(Lang::Ja, KEEP_SAME_KEY),
        "1 \u{4eba}\u{76ee}\u{306e}\u{7f72}\u{540d}\u{306f}\u{3001}\u{3053}\u{306e}\u{9375}\u{3067}\u{6e08}\u{3093}\u{3067}\u{3044}\u{307e}\u{3059}\u{3002}2 \u{4eba}\u{76ee}\u{306e}\u{65b9}\u{304c}\u{3001}\u{81ea}\u{5206}\u{306e}\u{9375}\u{3067}\u{7f72}\u{540d}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}\u{4f55}\u{3082}\u{5909}\u{308f}\u{3063}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}"
    );
}

fn plan(state: State, reason: Option<&str>) -> PlanStatus {
    let mut p: PlanStatus = serde_json::from_value(serde_json::json!({
        "plan_id": "pp-1",
        "plan_hash": HASH,
        "state": "pending",
    }))
    .unwrap();
    p.state = state;
    p.reason = reason.map(str::to_string);
    p
}

/// Keep is offered only for `needs_attention` with a reason of the class
/// a signed action of the plan clears, no lost safety of the diff
/// backup, and no cloned host id.
#[test]
fn keepable_follows_the_checks_of_the_executor() {
    let b = pezate_exec::PLAN_ACTION_REASONS[0];
    assert!(keepable(&plan(State::NeedsAttention, Some(b)), &[]));
    for r in pezate_exec::PLAN_ACTION_REASONS {
        assert!(keepable(&plan(State::NeedsAttention, Some(r)), &[]), "{r}");
    }
    assert!(!keepable(&plan(State::Done, Some(b)), &[]));
    assert!(!keepable(&plan(State::NeedsAttention, None), &[]));
    assert!(!keepable(
        &plan(State::NeedsAttention, Some("some_unknown_reason")),
        &[]
    ));
    let cloned = [pezate_ipc::warning::HOST_ID_CLONED.to_string()];
    assert!(!keepable(&plan(State::NeedsAttention, Some(b)), &cloned));
    let mut lost = plan(State::NeedsAttention, Some(b));
    lost.diff_backup = Some(pezate_ipc::DiffBackupStatus {
        copied_at: "2027-01-01T00:00:00Z".into(),
        snapshot_available: false,
        safety_lost: Some("diff_restore_incomplete".into()),
        drift: vec![],
    });
    assert!(!keepable(&lost, &[]));
    lost.diff_backup.as_mut().unwrap().safety_lost = None;
    assert!(keepable(&lost, &[]));
}

/// Every page of this module fits 80x24: 24 rows of at most 80 columns.
#[test]
fn the_pages_fit_80_by_24() {
    for lang in [Lang::En, Lang::Ja] {
        let lines = vec![
            t(lang, ROLLBACK_STOP).to_string(),
            t(lang, ROLLBACK_NO_ANSWER).to_string(),
            t(lang, KEEP_SIGNED_FIRST).to_string(),
        ];
        let rows = page(80, 24, "Plan pp-1", &lines, t(lang, KEYS_END));
        assert_eq!(rows.len(), 24);
        for r in &rows {
            assert!(pezate_i18n::width(r.as_str()) <= 80, "{}", r.as_str());
        }
        // Nothing of the lines is cut: folded, every word is there.
        let all: String = rows
            .iter()
            .map(|r| r.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(all.contains("STOP"));
        assert!(all.contains("WARN"));
    }
}

/// How a signed rollback ended, for the Menu: a refusal (nothing
/// changed) is `Refused` and the event `rollback refused`; an end in
/// `needs_attention` is `Stopped`; another answer `Answered`; the wait
/// closed before any answer `NoAnswer`. Each try is its own record and
/// signature.
#[test]
fn how_a_rollback_ended_is_told_to_the_menu() {
    let run = |answer: Option<Result<RolledBackByHand, String>>, closed: bool| {
        let mut steps = vec![key(b"G"), key(b"a"), typed(b"y\n")];
        steps.push(key(if closed { b"q" } else { b"\r" }));
        let tty = Tty::new(script(steps));
        let mut fake = Fake::new(&tty, rollback_parts());
        fake.answer = answer;
        let got = go_rollback_rolled(&tty, &mut fake, Lang::En);
        assert_eq!(fake.count("rollback_prepare"), 1);
        assert_eq!(fake.count("sign_send"), 1);
        got
    };
    let refused = format!(
        "executor refused: {} (the package manager is still at work)",
        pezate_exec::ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT
    );
    assert_eq!(
        run(Some(Err(refused)), false),
        (
            Outcome::Done {
                event: Some(EV_ROLLBACK_REFUSED)
            },
            Rolled::Refused
        )
    );
    assert_eq!(EV_ROLLBACK_REFUSED, "rollback refused");
    assert_eq!(
        run(
            Some(Ok(rolled(
                State::NeedsAttention,
                Some("rollback_not_booted")
            ))),
            false
        ),
        (signed_rollback(), Rolled::Stopped)
    );
    assert_eq!(
        run(Some(Ok(rolled(State::RolledBack, None))), false),
        (signed_rollback(), Rolled::Answered)
    );
    assert_eq!(run(None, true), (signed_rollback(), Rolled::NoAnswer));
    // An error that is not the executor's answer: no answer seen.
    assert_eq!(
        run(Some(Err("read failed".into())), false),
        (signed_rollback(), Rolled::NoAnswer)
    );
    assert_eq!(rolled_of(&Err("write failed".into())), Rolled::NoAnswer);
    // Nothing signed: nothing for the Menu.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"n\n")]));
    let mut fake = Fake::new(&tty, rollback_parts());
    assert_eq!(
        go_rollback_rolled(&tty, &mut fake, Lang::En),
        (not_sent(), Rolled::NotSent)
    );
}

/// A rollback of a plan the last `status` found in `needs_attention`:
/// its state and reason, as the executor gave them (escaped), come
/// before the question; none for another state.
#[test]
fn the_state_of_a_plan_in_needs_attention_comes_before_the_question() {
    let go = |now: Now| {
        let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"n\n")]));
        let mut fake = Fake::new(&tty, rollback_parts());
        fake.now = now;
        go_rollback(&tty, &mut fake, Lang::En);
        tty.out()
    };
    let out = go(Now {
        state: State::NeedsAttention,
        reason: Some("rollback_not_booted".into()),
    });
    let line = out
        .find("State now: needs_attention (rollback_not_booted).\n")
        .unwrap_or_else(|| panic!("{out}"));
    let fp = out.find(&format!("Key fingerprint: {FP}\n")).unwrap();
    let ask = out.find("Roll back this procedure? [y/N] ").unwrap();
    assert!(fp < line && line < ask, "{out}");
    let out = go(Now {
        state: State::NeedsAttention,
        reason: Some("bad\x1b[2Jcode".into()),
    });
    let line = out
        .lines()
        .find(|l| l.starts_with("State now: needs_attention ("))
        .unwrap_or_else(|| panic!("{out}"));
    assert!(!line.contains('\x1b'), "{line}");
    let out = go(Now {
        state: State::NeedsAttention,
        reason: None,
    });
    assert!(out.contains("State now: needs_attention (-).\n"), "{out}");
    let out = go(Now {
        state: State::Verifying,
        reason: None,
    });
    assert!(!out.contains("State now:"), "{out}");
    assert_eq!(
        state_now_line(
            Kind::Keep,
            &Now {
                state: State::NeedsAttention,
                reason: None
            },
            Lang::En
        ),
        None
    );
    assert_eq!(
        state_now_line(
            Kind::Rollback,
            &Now {
                state: State::NeedsAttention,
                reason: Some("rollback_not_booted".into())
            },
            Lang::Ja
        )
        .unwrap(),
        "\u{3044}\u{307e}\u{306e}\u{72b6}\u{614b}: needs_attention\u{ff08}rollback_not_booted\u{ff09}\u{3002}"
    );
}

/// A record whose `not_after` passed (it is good for 10 minutes, less
/// than the screen waits) is refused before the question: nothing is
/// asked or signed.
#[test]
fn an_expired_record_is_refused_before_the_question() {
    for (kind, parts) in [
        (Kind::Rollback, rollback_parts()),
        (Kind::Keep, keep_parts()),
    ] {
        let mut steps = vec![];
        if kind == Kind::Keep {
            steps.extend([key(b"\x1b[B"), key(b"\r")]);
        }
        steps.extend([key(b"G"), key(b"a"), typed(b"y\n"), typed(b"\n")]);
        let tty = Tty::new(script(steps));
        let mut fake = Fake::new(&tty, parts);
        fake.parts.not_after = "2027-01-01T09:59:59Z".into();
        let out = match kind {
            Kind::Rollback => go_rollback(&tty, &mut fake, Lang::En),
            Kind::Keep => go_keep(&tty, &mut fake, Lang::En),
        };
        assert_eq!(out, not_sent());
        assert_eq!(fake.count("sign_send"), 0);
        let all = tty.out();
        assert!(!all.contains("[y/N]"), "{all}");
        assert!(
            all.contains("The time to sign this ended at 2027-01-01T09:59:59Z. Nothing was signed. Open it again from the Menu.\n"),
            "{all}"
        );
    }
    let end = pezate_ipc::utc::parse("2027-01-01T10:10:00Z").unwrap();
    assert!(!expired("2027-01-01T10:10:00Z", Some(end - 1)));
    assert!(expired("2027-01-01T10:10:00Z", Some(end)));
    assert!(expired("not a time", Some(end - 1)));
    assert!(!expired("2027-01-01T10:10:00Z", None));
    assert_eq!(
        pezate_i18n::subst(t(Lang::Ja, EXPIRED), &[("time", "T")]),
        "\u{7f72}\u{540d}\u{3067}\u{304d}\u{308b}\u{6642}\u{523b}\u{ff08}T\u{ff09}\u{3092}\u{904e}\u{304e}\u{307e}\u{3057}\u{305f}\u{3002}\u{7f72}\u{540d}\u{306f}\u{3057}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}Menu \u{304b}\u{3089}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{958b}\u{3044}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}"
    );
}

/// In Japanese: the questions, the words of a no, and the last line of
/// the line form; the reasons of a keep with their codes.
#[test]
fn the_questions_are_in_the_display_language() {
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"n\n")]));
    let mut fake = Fake::new(&tty, rollback_parts());
    go_rollback(&tty, &mut fake, Lang::Ja);
    let out = tty.out();
    assert!(out.contains("\u{3053}\u{306e}\u{8a08}\u{753b}\u{3092}\u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{3057}\u{307e}\u{3059}\u{304b}? [y/N] "), "{out}");
    assert!(out.contains("[y/N] \u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{3057}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\n"), "{out}");
    assert!(out.contains("\u{30c0}\u{30c3}\u{30b7}\u{30e5}\u{30dc}\u{30fc}\u{30c9}\u{306b}\u{623b}\u{308b}\u{306b}\u{306f} Enter \u{3092}\u{62bc}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}\n"), "{out}");
    assert!(!out.contains("Roll back this procedure?"), "{out}");
    assert_eq!(t(Lang::Ja, KEEP_ASK), "\u{3053}\u{306e}\u{8a08}\u{753b}\u{3092}\u{4eca}\u{306e}\u{307e}\u{307e}\u{9589}\u{3058}\u{307e}\u{3059}\u{304b}?");
    assert_eq!(
        t(Lang::Ja, NOT_KEPT),
        "\u{9589}\u{3058}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}"
    );
    assert_eq!(t(Lang::Ja, FIXED_BY_HAND), "\u{30b5}\u{30fc}\u{30d0}\u{30fc}\u{3092}\u{624b}\u{3067}\u{76f4}\u{3057}\u{305f}\u{ff08}fixed_by_hand\u{ff09}");
    assert_eq!(t(Lang::Ja, ACCEPTED_AS_IS), "\u{30b5}\u{30fc}\u{30d0}\u{30fc}\u{3092}\u{78ba}\u{304b}\u{3081}\u{3001}\u{4eca}\u{306e}\u{307e}\u{307e}\u{3067}\u{3088}\u{3044}\u{3068}\u{5224}\u{65ad}\u{3057}\u{305f}\u{ff08}accepted_as_is\u{ff09}");
    assert_eq!(t(Lang::Ja, READ_TO_END), "\u{7d42}\u{308f}\u{308a}\u{307e}\u{3067}\u{8aad}\u{3080}\u{3068}\u{5148}\u{3078}\u{9032}\u{3081}\u{307e}\u{3059}\u{3002}{m} \u{884c}\u{4e2d} {n} \u{884c}\u{76ee}");
    assert_eq!(t(Lang::Ja, ROLLED_HERE_STOP), "\u{3053}\u{3053}\u{3067}\u{7f72}\u{540d}\u{3057}\u{305f}\u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{306f}\u{7d42}\u{308f}\u{3063}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}\u{65b0}\u{3057}\u{304f}\u{7f72}\u{540d}\u{3059}\u{308b}\u{524d}\u{306b}\u{3001}\u{3053}\u{306e}\u{8a08}\u{753b}\u{3092}\u{958b}\u{3044}\u{3066}\u{6b62}\u{307e}\u{3063}\u{305f}\u{7406}\u{7531}\u{3092}\u{898b}\u{3066}\u{3001}\u{30b5}\u{30fc}\u{30d0}\u{30fc}\u{3092}\u{624b}\u{3067}\u{78ba}\u{304b}\u{3081}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}");
    assert_eq!(t(Lang::Ja, ROLLED_HERE), "\u{3053}\u{306e}\u{8a08}\u{753b}\u{306e}\u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{306b}\u{306f}\u{3001}\u{3053}\u{3053}\u{3067}\u{7f72}\u{540d}\u{3057}\u{307e}\u{3057}\u{305f}\u{3002}\u{3044}\u{307e}\u{306e}\u{72b6}\u{614b}: {state}\u{3002}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{7f72}\u{540d}\u{3059}\u{308b}\u{306b}\u{306f}\u{3001}\u{30c0}\u{30c3}\u{30b7}\u{30e5}\u{30dc}\u{30fc}\u{30c9}\u{3092}\u{958b}\u{304d}\u{76f4}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}");
    assert_eq!(
        ROLLED_HERE,
        "You signed a rollback of this plan here. Its state now: {state}. To sign again, close and reopen the dashboard."
    );
    assert_eq!(
        ROLLED_HERE_STOP,
        "The rollback signed here did not complete. Before you sign a new one, open this plan to see why it stopped, and check the server by hand."
    );
}

#[path = "dashboard_second_tests.rs"]
mod second_tests;

#[path = "dashboard_write_out_tests.rs"]
mod write_out_tests;

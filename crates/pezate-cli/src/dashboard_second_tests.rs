// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The second approval of `pezate dashboard` with the scripted terminal
//! of the rollback's tests and a fake deciding part: no socket, no key,
//! no ssh-keygen.

use super::*;
use crate::dashboard::second::{self, Parts as SecondParts, Seconder};

const ASK: &str = "Approve this step? [y/N] ";

/// The parts of a second stage of two marked steps (3 and 5), each with
/// enough lines that the screen is longer than one window.
fn second_parts() -> SecondParts {
    let step = |i: usize| {
        let mut t = format!("\nStep {i}:\n  run: /usr/bin/true\n");
        for n in 0..12 {
            t.push_str(&format!("  line {n} of step {i}\n"));
        }
        (i, t)
    };
    SecondParts {
        not_reviewed: None,
        steps: vec![step(3), step(5)],
        check: the_check(),
        confirm: format!("Plan: pp-1\nplan_hash {HASH} approval_id {AID}\nSignature: second approval of 2 marked steps (namespace pezate-approval/1)\nFirst approval signed by: {OTHER_FP}\nSigning key: /k\nKey fingerprint: {FP}\n"),
        first_signer: Some(OTHER_FP.into()),
        other_required: false,
        fingerprint: FP.into(),
        not_after: "2027-01-01T10:10:00Z".into(),
    }
}

/// The fake deciding part of the second stage: every call is recorded.
struct Fake2 {
    parts: SecondParts,
    prepare: Result<(), String>,
    still: Result<(), Reopen>,
    /// The answers of the next `second_still` calls, before `still`.
    still_next: Vec<Result<(), Reopen>>,
    old: bool,
    sign: Result<String, String>,
    calls: Vec<String>,
    drawn: Vec<CheckValue>,
}

impl Fake2 {
    fn new(parts: SecondParts) -> Fake2 {
        Fake2 {
            parts,
            prepare: Ok(()),
            still: Ok(()),
            still_next: Vec::new(),
            old: false,
            sign: Ok("Approved (stage 2).\n".into()),
            calls: Vec::new(),
            drawn: Vec::new(),
        }
    }

    fn count(&self, what: &str) -> usize {
        self.calls.iter().filter(|c| c.starts_with(what)).count()
    }
}

impl Seconder for Fake2 {
    type Second = SecondParts;

    fn second_prepare(&mut self, plan_id: &str) -> Result<SecondParts, String> {
        self.calls.push(format!("prepare {plan_id}"));
        self.prepare.clone()?;
        Ok(self.parts.clone())
    }
    fn second_parts<'a>(&self, a: &'a SecondParts) -> &'a SecondParts {
        a
    }
    fn second_still(&mut self, _: &SecondParts) -> Result<(), Reopen> {
        self.calls.push("still".into());
        if self.still_next.is_empty() {
            self.still.clone()
        } else {
            self.still_next.remove(0)
        }
    }
    fn second_too_old(&self, _: &SecondParts) -> bool {
        self.old
    }
    fn second_can_ask(&mut self) -> Result<(), String> {
        self.calls.push("can_ask".into());
        Ok(())
    }
    fn second_sign_send(&mut self, a: SecondParts, drawn: &CheckValue) -> Result<String, String> {
        self.calls.push("sign_send".into());
        assert_eq!(*drawn, a.check);
        self.drawn.push(drawn.clone());
        self.sign.clone()
    }
}

fn go_second(tty: &Tty, fake: &mut Fake2, lang: Lang) -> Outcome {
    let term = Term::enter(tty.clone()).unwrap();
    let clock = tty.clone();
    let mut now = move || clock.at();
    let (term, out) = second::second(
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

fn not_decided() -> Outcome {
    Outcome::Notice(vec![
        "Not approved and not rejected. The plan still waits for its second approval until 2027-01-01T10:10:00Z. Next time, every step is asked again.".to_string(),
    ])
}

/// The screen read starts with the count of marked steps and ends with
/// the record's line; the auditor's line comes first when there is one.
#[test]
fn the_second_screen_shows_the_marked_steps_only() {
    let mut p = second_parts();
    let text = second::screen_of(&p, Lang::En).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0],
        "Second approval. This shows only the 2 marked steps, not the whole plan."
    );
    assert_eq!(lines[2], "Step 3:");
    assert!(text.contains("\nStep 5:\n"), "{text}");
    assert_eq!(
        *lines.last().unwrap(),
        format!("plan_hash {HASH} approval_id {AID}")
    );
    p.not_reviewed = Some(crate::screen::not_reviewed_line("ai_failed"));
    let text = second::screen_of(&p, Lang::En).unwrap();
    assert_eq!(
        text.lines().nth(1),
        Some(crate::screen::not_reviewed_line("ai_failed").as_str())
    );
    let ja = second::screen_of(&second_parts(), Lang::Ja).unwrap();
    assert_eq!(
        ja.lines().next(),
        Some("2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{3067}\u{3059}\u{3002}\u{8a08}\u{753b}\u{306e}\u{5168}\u{90e8}\u{3067}\u{306f}\u{306a}\u{304f}\u{3001}\u{5370}\u{306e}\u{4ed8}\u{3044}\u{305f} 2 \u{500b}\u{306e}\u{30b9}\u{30c6}\u{30c3}\u{30d7}\u{3060}\u{3051}\u{3092}\u{8868}\u{793a}\u{3057}\u{3066}\u{3044}\u{307e}\u{3059}\u{3002}")
    );
}

/// `a` does nothing before the last line was shown; after it, the lines
/// to confirm on, then each marked step with its own question, in order;
/// on a yes to every one, the passphrase line and one signature of the
/// record read.
#[test]
fn every_marked_step_is_asked_one_by_one_before_the_signature() {
    let tty = Tty::new(script(vec![
        key(b"a"),
        key(b"\r"),
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        typed(b"yes\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake2::new(second_parts());
    assert_eq!(
        go_second(&tty, &mut fake, Lang::En),
        Outcome::Done {
            event: Some(second::EV_SECOND)
        }
    );
    assert_eq!(
        fake.calls,
        ["prepare pp-1", "still", "can_ask", "still", "sign_send"]
    );
    assert_eq!(fake.drawn, [the_check()]);
    let out = tty.out();
    assert!(
        out.contains("Read to the end to go on. Line 20 of "),
        "{out}"
    );
    assert!(out.contains("a Second approval...  q Back"), "{out}");
    let confirm = out.find(&second_parts().confirm).unwrap();
    let first = out.find("Step 3 (1 of 2)\n").unwrap();
    let ask1 = out.find(ASK).unwrap();
    let second_step = out.find("Step 5 (2 of 2)\n").unwrap();
    let ask2 = out.rfind(ASK).unwrap();
    let pass = out
        .find("ssh-keygen now asks for your passphrase. Nothing appears while you type.\n")
        .unwrap();
    let done = out.find("Approved (stage 2).\n").unwrap();
    assert!(
        confirm < first && first < ask1 && ask1 < second_step && second_step < ask2,
        "{out}"
    );
    assert!(ask2 < pass && pass < done, "{out}");
    assert_eq!(out.matches(ASK).count(), 2, "{out}");
    // Each step is shown again in line form before its question.
    assert!(out[first..ask1].contains("line 11 of step 3"), "{out}");
    assert!(
        out[second_step..ask2].contains("line 11 of step 5"),
        "{out}"
    );
    assert!(
        out.contains("First approval signed by: SHA256:bbbb"),
        "{out}"
    );
}

/// Any answer but a yes, at any step, only goes back: nothing is signed
/// or sent, the plan waits until its time, and the next time every step
/// is asked again from the first.
#[test]
fn an_answer_but_yes_only_goes_back_and_the_next_try_starts_again() {
    for at in 0..2 {
        for no in [&b"n\n"[..], b"\n", b"no\n", b"yes please\n", b"ja\n"] {
            let mut steps = vec![key(b"G"), key(b"a")];
            for _ in 0..at {
                steps.push(typed(b"y\n"));
            }
            steps.push(typed(no));
            steps.push(typed(b"\n"));
            let tty = Tty::new(script(steps));
            let mut fake = Fake2::new(second_parts());
            assert_eq!(
                go_second(&tty, &mut fake, Lang::En),
                not_decided(),
                "{at} {no:?}"
            );
            assert_eq!(fake.count("sign_send"), 0);
            let out = tty.out();
            assert_eq!(out.matches(ASK).count(), at + 1, "{out}");
            assert!(out.contains("Not approved and not rejected."), "{out}");
            assert!(!out.contains("ssh-keygen now asks"), "{out}");
            // The next try: a new record, every step asked from the first.
            let tty = Tty::new(script(vec![
                key(b"G"),
                key(b"a"),
                typed(b"y\n"),
                typed(b"y\n"),
                typed(b"\n"),
            ]));
            assert_eq!(
                go_second(&tty, &mut fake, Lang::En),
                Outcome::Done {
                    event: Some(second::EV_SECOND)
                }
            );
            assert_eq!(fake.count("prepare"), 2);
            assert_eq!(fake.count("sign_send"), 1);
            let out = tty.out();
            let first = out.find("Step 3 (1 of 2)\n").unwrap();
            assert!(first < out.find("Step 5 (2 of 2)\n").unwrap());
        }
    }
    // The whole plan first when the auditor did not review it; a no there
    // asks no step.
    let mut p = second_parts();
    p.not_reviewed = Some(crate::screen::not_reviewed_line("ai_failed"));
    let tty = Tty::new(script(vec![
        key(b"G"),
        key(b"a"),
        typed(b"n\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake2::new(p);
    assert_eq!(go_second(&tty, &mut fake, Lang::En), not_decided());
    let out = tty.out();
    assert!(
        out.contains("Approve this procedure although the auditor did not review it? [y/N] "),
        "{out}"
    );
    assert_eq!(out.matches(ASK).count(), 0, "{out}");
    assert_eq!(fake.count("sign_send"), 0);
}

/// Typed ahead, in one read: nothing answers a question, nothing is
/// signed.
#[test]
fn a_yes_typed_ahead_answers_no_step() {
    for bytes in [&b"Gay\ny\n"[..], b"Ga\ry\ry\r"] {
        let tty = Tty::new(script(vec![key(bytes)]));
        let mut fake = Fake2::new(second_parts());
        assert_eq!(go_second(&tty, &mut fake, Lang::En), Outcome::Back);
        assert_eq!(fake.count("sign_send"), 0);
        assert_eq!(fake.count("still"), 0);
    }
    let tty = Tty::new(script(vec![key(b"G"), key(b"a\ny\ny\n")]));
    let mut fake = Fake2::new(second_parts());
    assert_eq!(go_second(&tty, &mut fake, Lang::En), not_decided());
    assert_eq!(fake.count("sign_send"), 0);
    // Between two questions too: a second yes typed with the first.
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"y\ny\n")]));
    let mut fake = Fake2::new(second_parts());
    assert_eq!(go_second(&tty, &mut fake, Lang::En), not_decided());
    assert_eq!(fake.count("sign_send"), 0);
}

/// With `approval.second_signer = "other"`, the key of the first
/// approval is refused before any question; the executor's refusal of
/// it gets the same line.
#[test]
fn the_key_of_the_first_approval_is_refused_before_the_questions() {
    let mut p = second_parts();
    p.first_signer = Some(FP.into());
    p.other_required = true;
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"\n")]));
    let mut fake = Fake2::new(p);
    assert_eq!(
        go_second(&tty, &mut fake, Lang::En),
        Outcome::Done { event: None }
    );
    assert_eq!(fake.calls, ["prepare pp-1", "still", "can_ask"]);
    let out = tty.out();
    assert!(!out.contains("[y/N]"), "{out}");
    assert!(
        out.contains("This key made the first approval. The second approval needs another person's key. Nothing was signed.\n"),
        "{out}"
    );
    let tty = Tty::new(script(vec![
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        typed(b"y\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake2::new(second_parts());
    fake.sign = Err("executor refused: second_signer_must_differ (same key)".into());
    assert_eq!(
        go_second(&tty, &mut fake, Lang::En),
        Outcome::Done { event: None }
    );
    let out = tty.out();
    assert!(
        out.contains("This key made the first approval. The second approval needs another person's key. Nothing was signed.\nexecutor refused: second_signer_must_differ (same key)\n"),
        "{out}"
    );
}

/// With `approval.second_signer = "same"` (or not known), the same key
/// is not refused by the screen: the questions are asked and the
/// executor decides.
#[test]
fn the_same_key_is_not_refused_by_the_screen_without_other() {
    let mut p = second_parts();
    p.first_signer = Some(FP.into());
    p.other_required = false;
    let tty = Tty::new(script(vec![
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        typed(b"y\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake2::new(p);
    assert_eq!(
        go_second(&tty, &mut fake, Lang::En),
        Outcome::Done {
            event: Some(second::EV_SECOND)
        }
    );
    assert_eq!(fake.count("sign_send"), 1);
    let out = tty.out();
    assert!(!out.contains("This key made the first approval."), "{out}");
    assert_eq!(out.matches(ASK).count(), 2, "{out}");
}

/// After the last yes, one more `status` must still find the plan in
/// `awaiting_second` under the same hash; otherwise nothing is signed.
#[test]
fn a_plan_changed_during_the_questions_is_not_signed() {
    for r in [
        Reopen::Changed,
        Reopen::Failed("cannot connect to the executor".into()),
    ] {
        let tty = Tty::new(script(vec![
            key(b"G"),
            key(b"a"),
            typed(b"y\n"),
            typed(b"y\n"),
            typed(b"\n"),
        ]));
        let mut fake = Fake2::new(second_parts());
        fake.still_next = vec![Ok(()), Err(r)];
        assert_eq!(
            go_second(&tty, &mut fake, Lang::En),
            Outcome::Done { event: None }
        );
        assert_eq!(fake.calls, ["prepare pp-1", "still", "can_ask", "still"]);
        let out = tty.out();
        assert_eq!(out.matches(ASK).count(), 2, "{out}");
        assert!(out.contains(&format!("{CHANGED}\n")), "{out}");
        assert!(!out.contains("ssh-keygen now asks"), "{out}");
    }
}

/// A record with no marked step and no question on the whole plan is
/// refused: nothing is shown, asked or signed.
#[test]
fn a_record_with_nothing_to_confirm_is_refused() {
    let mut p = second_parts();
    p.steps.clear();
    p.not_reviewed = None;
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"\n")]));
    let mut fake = Fake2::new(p);
    assert_eq!(
        go_second(&tty, &mut fake, Lang::En),
        Outcome::Notice(vec!["refusing to continue: nothing_to_confirm".to_string()])
    );
    assert_eq!(fake.calls, ["prepare pp-1"]);
    assert!(!tty.out().contains("[y/N]"));
    // With only the question on the whole plan, it is asked.
    let mut p = second_parts();
    p.steps.clear();
    p.not_reviewed = Some("The auditor did not review this plan.".into());
    let tty = Tty::new(script(vec![
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake2::new(p);
    assert_eq!(
        go_second(&tty, &mut fake, Lang::En),
        Outcome::Done {
            event: Some(second::EV_SECOND)
        }
    );
}

/// Opened more than 15 minutes ago by the screen's clock or the deciding
/// part's, changed, or past `not_after`: nothing is asked or signed;
/// the time the answers took counts too.
#[test]
fn an_old_changed_or_expired_record_is_not_signed() {
    let changed = Outcome::Notice(vec![CHANGED.to_string()]);
    let too_old = Outcome::Notice(vec![TOO_OLD.to_string()]);
    let tty = Tty::new(script(vec![key(b"G"), key(b"a")]));
    let mut fake = Fake2::new(second_parts());
    fake.still = Err(Reopen::Changed);
    assert_eq!(go_second(&tty, &mut fake, Lang::En), changed);
    assert_eq!(fake.calls, ["prepare pp-1", "still"]);
    let tty = Tty::new(script(vec![key(b"G"), key(b"a")]));
    let mut fake = Fake2::new(second_parts());
    fake.old = true;
    assert_eq!(go_second(&tty, &mut fake, Lang::En), too_old);
    assert_eq!(fake.calls, ["prepare pp-1"]);
    let tty = Tty::new(script(vec![
        key(b"G"),
        vec![Step::Sleep(Duration::from_secs(15 * 60))],
        key(b"a"),
    ]));
    let mut fake = Fake2::new(second_parts());
    assert_eq!(go_second(&tty, &mut fake, Lang::En), too_old);
    // The answers took more than 15 minutes.
    let tty = Tty::new(script(vec![
        key(b"G"),
        key(b"a"),
        typed(b"y\n"),
        vec![Step::Sleep(Duration::from_secs(15 * 60))],
        typed(b"y\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake2::new(second_parts());
    assert_eq!(
        go_second(&tty, &mut fake, Lang::En),
        Outcome::Done { event: None }
    );
    assert_eq!(fake.count("sign_send"), 0);
    assert!(tty.out().contains(&format!("{TOO_OLD}\n")));
    // Past `not_after`: not asked.
    let mut p = second_parts();
    p.not_after = "2027-01-01T09:59:00Z".into();
    let tty = Tty::new(script(vec![key(b"G"), key(b"a"), typed(b"\n")]));
    let mut fake = Fake2::new(p);
    assert_eq!(
        go_second(&tty, &mut fake, Lang::En),
        Outcome::Done { event: None }
    );
    let out = tty.out();
    assert!(!out.contains("[y/N]"), "{out}");
    assert!(out.contains("The time to sign this ended at 2027-01-01T09:59:00Z. Nothing was signed. Open it again from the Menu.\n"), "{out}");
    assert_eq!(fake.count("sign_send"), 0);
    // A refused `show_second`: a notice, nothing read.
    let tty = Tty::new(script(vec![]));
    let mut fake = Fake2::new(second_parts());
    fake.prepare = Err("executor refused: not_awaiting_second (refused by the executor)".into());
    assert_eq!(
        go_second(&tty, &mut fake, Lang::En),
        Outcome::Notice(vec![
            "executor refused: not_awaiting_second (refused by the executor)".into()
        ])
    );
}

/// The texts, exact in English and in Japanese; in Japanese the
/// questions too.
#[test]
fn the_texts_of_the_second_approval() {
    assert_eq!(
        second::SHOWS_ONLY,
        "Second approval. This shows only the {k} marked steps, not the whole plan."
    );
    assert_eq!(
        second::NOT_DECIDED,
        "Not approved and not rejected. The plan still waits for its second approval until {time}. Next time, every step is asked again."
    );
    assert_eq!(second::STEP_OF, "Step {i} ({n} of {k})");
    assert_eq!(
        crate::dashboard::approve::NEEDS_SECOND,
        "This plan needs a second approval. Go back, press m, and choose Second approval."
    );
    assert_eq!(
        crate::dashboard::approve::t(Lang::Ja, crate::dashboard::approve::NEEDS_SECOND),
        "\u{3053}\u{306e}\u{8a08}\u{753b}\u{306b}\u{306f} 2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{304c}\u{8981}\u{308a}\u{307e}\u{3059}\u{3002}\u{623b}\u{3063}\u{3066} m \u{306e}\u{30e1}\u{30cb}\u{30e5}\u{30fc}\u{304b}\u{3089}\u{300c}2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{300d}\u{3092}\u{9078}\u{3093}\u{3067}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}"
    );
    assert_eq!(
        crate::dashboard::signed::t(Lang::Ja, second::SHOWS_ONLY),
        "2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{3067}\u{3059}\u{3002}\u{8a08}\u{753b}\u{306e}\u{5168}\u{90e8}\u{3067}\u{306f}\u{306a}\u{304f}\u{3001}\u{5370}\u{306e}\u{4ed8}\u{3044}\u{305f} {k} \u{500b}\u{306e}\u{30b9}\u{30c6}\u{30c3}\u{30d7}\u{3060}\u{3051}\u{3092}\u{8868}\u{793a}\u{3057}\u{3066}\u{3044}\u{307e}\u{3059}\u{3002}"
    );
    assert_eq!(
        pezate_i18n::tr(Lang::Ja, "dash.help_second", "-"),
        "\u{30c0}\u{30c3}\u{30b7}\u{30e5}\u{30dc}\u{30fc}\u{30c9}\u{3067}\u{306f}\u{3001}2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{306e}\u{30b9}\u{30c6}\u{30c3}\u{30d7}\u{306b}\u{300c}\u{3044}\u{3044}\u{3048}\u{300d}\u{3068}\u{7b54}\u{3048}\u{3066}\u{3082}\u{3001}\u{623b}\u{308b}\u{3060}\u{3051}\u{3067}\u{3059}\u{3002}pezate approve --dangerous \u{3067}\u{306f}\u{3001}\u{8a08}\u{753b}\u{5168}\u{4f53}\u{3092}\u{5374}\u{4e0b}\u{3057}\u{307e}\u{3059}\u{3002}"
    );
    assert_eq!(
        second::not_decided_line("2027-01-01T10:10:00Z", Lang::Ja),
        "\u{627f}\u{8a8d}\u{3082}\u{5374}\u{4e0b}\u{3082}\u{3057}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}\u{8a08}\u{753b}\u{306f} 2027-01-01T10:10:00Z \u{307e}\u{3067} 2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{3092}\u{5f85}\u{3061}\u{307e}\u{3059}\u{3002}\u{6b21}\u{306b}\u{958b}\u{3044}\u{305f}\u{3068}\u{304d}\u{306f}\u{3001}\u{3059}\u{3079}\u{3066}\u{306e}\u{30b9}\u{30c6}\u{30c3}\u{30d7}\u{3092}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{305f}\u{305a}\u{306d}\u{307e}\u{3059}\u{3002}"
    );
    assert_eq!(
        second::step_of_line(3, 1, 2, Lang::Ja),
        "\u{30b9}\u{30c6}\u{30c3}\u{30d7} 3\u{ff08}2 \u{500b}\u{4e2d} 1 \u{500b}\u{76ee}\u{ff09}"
    );
    let tty = Tty::new(script(vec![
        key(b"G"),
        key(b"a"),
        typed(b"n\n"),
        typed(b"\n"),
    ]));
    let mut fake = Fake2::new(second_parts());
    let got = go_second(&tty, &mut fake, Lang::Ja);
    assert_eq!(
        got,
        Outcome::Notice(vec![second::not_decided_line(
            "2027-01-01T10:10:00Z",
            Lang::Ja
        )])
    );
    let out = tty.out();
    assert!(
        out.contains("\u{3053}\u{306e}\u{30b9}\u{30c6}\u{30c3}\u{30d7}\u{3092}\u{627f}\u{8a8d}\u{3057}\u{307e}\u{3059}\u{304b}? [y/N] "),
        "{out}"
    );
    assert!(
        out.contains("a 2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}...  q "),
        "{out}"
    );
}

/// The page of the second approval fits 80x24 in English and Japanese,
/// nothing cut.
#[test]
fn the_second_page_fits_80_by_24() {
    for lang in [Lang::En, Lang::Ja] {
        let text = second::screen_of(&second_parts(), lang).unwrap();
        let lines: Vec<String> = text.lines().map(str::to_string).collect();
        let rows = page(80, 24, "Plan pp-1", &lines, t(lang, second::KEYS_SECOND));
        assert_eq!(rows.len(), 24);
        for r in &rows {
            assert!(pezate_i18n::width(r.as_str()) <= 80, "{}", r.as_str());
        }
        let line = second::not_decided_line("2027-01-01T10:10:00Z", lang);
        let rows = page(80, 24, "Plan pp-1", &[line], t(lang, KEYS_END));
        assert_eq!(rows.len(), 24);
        for r in &rows {
            assert!(pezate_i18n::width(r.as_str()) <= 80, "{}", r.as_str());
        }
    }
}

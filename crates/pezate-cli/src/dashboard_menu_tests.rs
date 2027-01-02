// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The Menu of `pezate dashboard` with the scripted terminal and the
//! fake executor of the dashboard's tests, and fake commands: no
//! socket, no file.

use pezate_i18n::Lang;
use pezate_review::CheckValue;

use super::*;
use crate::dashboard::approve::{Decider, Listed, Reopen};
use crate::dashboard::menu::{self, Commands, Item};
use pezate_ipc::hand_off::HandOffState;

/// The commands of the Menu, recorded; the deciding part of the
/// approval is not reached in these tests (`prepare` refuses).
struct Cmds {
    calls: Vec<String>,
    pause: Result<String, String>,
    resume: Result<String, String>,
    check: Result<String, String>,
    integrity: Result<String, String>,
    audit: (String, u8),
    planner: Option<(String, u8)>,
    /// The answers of the next `hand_off_state` calls; `stored` after
    /// them.
    hand_off_states: Vec<Result<Option<HandOffState>, String>>,
}

impl Cmds {
    fn new() -> Cmds {
        Cmds {
            calls: Vec::new(),
            pause: Ok("Paused.".into()),
            resume: Ok("Resumed.".into()),
            check: Ok("Asked systemd to start pezate-fetch.service.".into()),
            integrity: Ok("Scan: finished\nPackage checks are a hint.".into()),
            audit: ("Chain is internally consistent.".into(), 0),
            planner: None,
            hand_off_states: Vec::new(),
        }
    }
}

impl Commands for Cmds {
    fn pause(&mut self) -> Result<String, String> {
        self.calls.push("pause".into());
        self.pause.clone()
    }
    fn resume(&mut self) -> Result<String, String> {
        self.calls.push("resume".into());
        self.resume.clone()
    }
    fn check(&mut self, _: Lang) -> Result<String, String> {
        self.calls.push("check".into());
        self.check.clone()
    }
    fn integrity(&mut self) -> Result<String, String> {
        self.calls.push("integrity".into());
        self.integrity.clone()
    }
    fn audit(&mut self) -> (String, u8) {
        self.calls.push("audit".into());
        self.audit.clone()
    }
    fn planner_record(&mut self, plan_id: &str) -> Option<(String, u8)> {
        self.calls.push(format!("planner {plan_id}"));
        self.planner.clone()
    }
}

impl Decider for Cmds {
    type Prepared = ();

    fn prepare(&mut self, plan_id: &str, _: usize) -> Result<(), String> {
        self.calls.push(format!("prepare {plan_id}"));
        Err("not offered in this test".into())
    }
    fn screen<'p>(&self, _: &'p ()) -> &'p str {
        panic!("no screen")
    }
    fn screen_at(&mut self, _: &(), _: usize) -> String {
        panic!("no screen")
    }
    fn check_value(&self, _: &()) -> Result<CheckValue, String> {
        panic!("no record")
    }
    fn still_pending(&mut self, _: &()) -> Result<Option<String>, Reopen> {
        panic!("no record")
    }
    fn still_listed(&mut self, plan_id: &str, _: &str) -> Result<(), Reopen> {
        self.calls.push(format!("still_listed {plan_id}"));
        Err(Reopen::Changed)
    }
    fn listed_plans(&mut self) -> Result<Vec<Listed>, String> {
        panic!("no record")
    }
    fn too_old(&self, _: &()) -> bool {
        panic!("no record")
    }
    fn confirm_lines(&self, _: &(), _: Option<&str>) -> Result<String, String> {
        panic!("no record")
    }
    fn can_ask(&mut self) -> Result<(), String> {
        panic!("no question")
    }
    fn sign_send(&mut self, _: (), _: &CheckValue) -> Result<String, String> {
        panic!("nothing is signed from the Menu")
    }
    fn reject(&mut self, plan_id: &str, reason: String) -> Result<(), String> {
        self.calls.push(format!("reject {plan_id} {reason}"));
        Ok(())
    }
}

impl crate::dashboard::signed::Signer for Cmds {
    type Act = ();

    fn rollback_prepare(&mut self, plan_id: &str) -> Result<(), String> {
        self.calls.push(format!("rollback_prepare {plan_id}"));
        Err("not offered in this test".into())
    }
    fn keep_prepare(&mut self, plan_id: &str, reason: &'static str) -> Result<(), String> {
        self.calls.push(format!("keep_prepare {plan_id} {reason}"));
        Err("not offered in this test".into())
    }
    fn parts<'a>(&self, _: &'a ()) -> &'a crate::dashboard::signed::Parts {
        panic!("no record")
    }
    fn still(&mut self, _: &()) -> Result<crate::dashboard::signed::Now, Reopen> {
        panic!("no record")
    }
    fn act_too_old(&self, _: &()) -> bool {
        panic!("no record")
    }
    fn act_can_ask(&mut self, _: crate::dashboard::signed::Kind) -> Result<(), String> {
        panic!("no question")
    }
    fn act_sign_send(
        &mut self,
        _: (),
        _: &CheckValue,
    ) -> Result<crate::dashboard::signed::Sent, String> {
        panic!("nothing is signed in these tests")
    }
}

impl crate::dashboard::second::Seconder for Cmds {
    type Second = ();

    fn second_prepare(&mut self, plan_id: &str) -> Result<(), String> {
        self.calls.push(format!("second_prepare {plan_id}"));
        Err("not offered in this test".into())
    }
    fn second_parts<'a>(&self, _: &'a ()) -> &'a crate::dashboard::second::Parts {
        panic!("no record")
    }
    fn second_still(&mut self, _: &()) -> Result<(), Reopen> {
        panic!("no record")
    }
    fn second_too_old(&self, _: &()) -> bool {
        panic!("no record")
    }
    fn second_can_ask(&mut self) -> Result<(), String> {
        panic!("no question")
    }
    fn second_sign_send(&mut self, _: (), _: &CheckValue) -> Result<String, String> {
        panic!("nothing is signed in these tests")
    }
}

impl crate::dashboard::write_out::Writer for Cmds {
    fn as_root(&self) -> bool {
        false
    }
    fn before(&mut self, _: &str, plan_id: &str) -> Result<(), crate::hand_off::Failed> {
        self.calls.push(format!("hand_off_before {plan_id}"));
        Ok(())
    }
    fn write(&mut self, dest: &str, plan_id: &str) -> Result<String, crate::hand_off::Failed> {
        self.calls.push(format!("hand_off_write {dest} {plan_id}"));
        Ok(format!("Written to: {dest}/{plan_id}\n"))
    }
    fn hand_off_state(&mut self, plan_id: &str) -> Result<Option<HandOffState>, String> {
        self.calls.push(format!("hand_off_state {plan_id}"));
        if self.hand_off_states.is_empty() {
            Ok(Some(HandOffState::Stored))
        } else {
            self.hand_off_states.remove(0)
        }
    }
}

const ENTER: &[u8] = b"\r";
const DOWN: &[u8] = b"\x1b[B";
const BACK_TAB: &[u8] = b"\x1b[Z";

/// A line typed in line form, after the terminal was quiet for longer
/// than the question waits for.
fn typed(line: &[u8]) -> [Step; 2] {
    [
        Step::Sleep(Duration::from_millis(500)),
        Step::Input(line.to_vec()),
    ]
}

/// The dashboard with the Menu's commands, in `lang`.
fn go_with(tty: &Tty, fake: &mut Fake, cmds: &mut Cmds, lang: Lang) {
    let first = read(fake);
    let clock = tty.clone();
    run_with(
        tty.clone(),
        fake,
        first,
        Duration::from_secs(5),
        move || clock.at(),
        Some(cmds),
        lang,
    )
    .unwrap();
}

/// The requests the fake executor got other than the reads.
fn not_reads(fake: &Fake) -> Vec<AdminRequest> {
    fake.requests
        .iter()
        .filter(|r| {
            !matches!(
                r,
                AdminRequest::Status {} | AdminRequest::List { state: None }
            )
        })
        .cloned()
        .collect()
}

/// `line` as the line form writes it: folded at its width.
fn folded(line: &str) -> String {
    pezate_i18n::wrap(line, pezate_i18n::WRAP_WIDTH, &[]).join("\n")
}

fn out(tty: &Tty) -> String {
    String::from_utf8_lossy(&tty.0.borrow().out).to_string()
}

/// The screens drawn whose first row has `title`.
fn pages(tty: &Tty, title: &str) -> Vec<Vec<String>> {
    frames(&tty.0.borrow().out)
        .into_iter()
        .filter(|f| f.first().is_some_and(|r| r.contains(title)))
        .collect()
}

fn two_plans() -> ExecStatus {
    status(
        vec![
            real_plan(ID_A, State::Pending, "1 package: openssl"),
            real_plan(ID_B, State::Verifying, "1 package: curl"),
        ],
        &[],
    )
}

fn menu_app(s: ExecStatus, lang: Lang) -> App {
    let (mut app, _) = app_after(vec![Ok(s)], Local::default());
    app.allow_approvals();
    app.set_lang(lang);
    app
}

/// Criterion 69: on 80x24 the whole Menu is in view, in English and in
/// Japanese, and the line of keys of the panes has `m Menu` and the
/// time of the last read.
#[test]
fn the_whole_menu_fits_80x24_in_english_and_japanese() {
    let english = [
        format!("Plan {ID_A}   pending"),
        "> Read in full".into(),
        "  Reject".into(),
        "  Show the planner's record".into(),
        "This server".into(),
        "  Details".into(),
        "  Pause new plans".into(),
        "  Look for updates now".into(),
        "  All plans".into(),
        "  Programs found by the scan".into(),
        "  Check the audit log".into(),
        String::new(),
        "To change the settings, leave this screen and type: pezate setup".into(),
    ];
    let japanese = [
        format!("\u{8a08}\u{753b} {ID_A}   pending"),
        "> \u{5168}\u{90e8}\u{3092}\u{8aad}\u{3080}".into(),
        "  \u{5374}\u{4e0b}\u{3059}\u{308b}".into(),
        "  \u{5206}\u{6790}\u{5f79}\u{306e}\u{8a18}\u{9332}\u{3092}\u{898b}\u{308b}".into(),
        "\u{3053}\u{306e}\u{30b5}\u{30fc}\u{30d0}\u{30fc}".into(),
        "  \u{8a73}\u{3057}\u{3044}\u{72b6}\u{614b}".into(),
        "  \u{65b0}\u{3057}\u{3044}\u{8a08}\u{753b}\u{3092}\u{6b62}\u{3081}\u{308b}".into(),
        "  \u{4eca}\u{3059}\u{3050}\u{66f4}\u{65b0}\u{3092}\u{63a2}\u{3059}".into(),
        "  \u{3059}\u{3079}\u{3066}\u{306e}\u{8a08}\u{753b}".into(),
        "  \u{8d70}\u{67fb}\u{3067}\u{898b}\u{3064}\u{304b}\u{3063}\u{305f}\u{30d7}\u{30ed}\u{30b0}\u{30e9}\u{30e0}".into(),
        "  \u{76e3}\u{67fb}\u{30ed}\u{30b0}\u{3092}\u{78ba}\u{304b}\u{3081}\u{308b}".into(),
        String::new(),
        "\u{8a2d}\u{5b9a}\u{3092}\u{5909}\u{3048}\u{308b}\u{306b}\u{306f}\u{3001}\u{3053}\u{306e}\u{753b}\u{9762}\u{3092}\u{51fa}\u{3066}\u{6b21}\u{3092}\u{5165}\u{529b}\u{3057}\u{307e}\u{3059}: pezate setup".into(),
    ];
    for (lang, want, keys, title) in [
        (
            Lang::En,
            &english,
            "Up/Down Choose  Enter Open  q Back  ? Help",
            "Menu",
        ),
        (
            Lang::Ja,
            &japanese,
            "Up/Down \u{9078}\u{3076}  Enter \u{958b}\u{304f}  q \u{623b}\u{308b}  ? \u{30d8}\u{30eb}\u{30d7}",
            "\u{30e1}\u{30cb}\u{30e5}\u{30fc}",
        ),
    ] {
        let mut app = menu_app(two_plans(), lang);
        let (rows, _) = app.render(BIG, Some(T0));
        let bottom = rows[23].as_str();
        let (main_keys, updated) = match lang {
            Lang::Ja => (
                "q \u{7d42}\u{4e86}  Enter \u{958b}\u{304f}  Tab \u{6b21}\u{306e}\u{67a0}  m \u{30e1}\u{30cb}\u{30e5}\u{30fc}  ? \u{30d8}\u{30eb}\u{30d7}",
                "\u{66f4}\u{65b0} 2027-01-15 08:00:00Z",
            ),
            _ => (
                "q Quit  Enter Open  Tab Pane  m Menu  ? Help",
                "updated 2027-01-15 08:00:00Z",
            ),
        };
        assert!(bottom.starts_with(&format!(" {main_keys}")), "{bottom}");
        assert!(bottom.contains(updated), "{bottom}");
        assert_eq!(app.key(Key::Char('m')), Action::None);
        let (rows, cursor) = app.render(BIG, Some(T0));
        assert_eq!(rows.len(), 24);
        for r in &rows {
            assert!(pezate_i18n::width(r.as_str()) <= 80, "{}", r.as_str());
        }
        assert!(
            rows[0].as_str().starts_with(&format!("+- {title} -")),
            "{}",
            rows[0].as_str()
        );
        let body = pane_rows(&rows, title);
        assert_eq!(body[..want.len()], want[..], "{lang:?}");
        // Under the setup line: the line with the chosen entry's command,
        // and its description, all three rows.
        let mut about = vec![menu::about_line(76, Some("pezate show <id>"))];
        about.extend(
            [
                crate::dashboard::words::ABOUT_READ_IN_FULL_1,
                crate::dashboard::words::ABOUT_READ_IN_FULL_2,
                crate::dashboard::words::ABOUT_READ_IN_FULL_3,
            ]
            .iter()
            .map(|r| crate::dashboard::words::t(lang, r).to_string()),
        );
        assert_eq!(body[want.len()..want.len() + 4], about[..], "{lang:?}");
        assert!(body[want.len() + 4..].iter().all(String::is_empty));
        assert_eq!(rows[23].as_str(), format!(" {keys}"));
        // The cursor is on the chosen entry.
        assert_eq!(cursor, Some((2, 2)));
    }
}

/// The entries follow the plan chosen in the pane in use and whether
/// the executor is paused; without the commands only All plans is
/// offered.
#[test]
fn the_entries_follow_the_plan_and_the_pause() {
    let items = |app: &App| match &app.screen {
        Screen::Menu(m) => (m.plan.clone(), m.items.clone()),
        _ => panic!("no menu"),
    };
    let mut app = menu_app(two_plans(), Lang::En);
    app.open_menu();
    let (plan, got) = items(&app);
    assert_eq!(plan.map(|p| p.plan_id), Some(ID_A.to_string()));
    assert_eq!(
        got,
        [
            Item::ReadInFull,
            Item::Reject,
            Item::Planner,
            Item::Details,
            Item::Pause,
            Item::Check,
            Item::AllPlans,
            Item::Integrity,
            Item::Audit
        ]
    );
    // The plan being applied, chosen in Apply and rollback.
    app.back_to_main();
    app.key(Key::Tab);
    assert_eq!(app.focus(), Pane::Apply);
    assert_eq!(app.apply_selected().as_deref(), Some(ID_B));
    app.open_menu();
    let (plan, got) = items(&app);
    assert_eq!(plan.map(|p| p.plan_id), Some(ID_B.to_string()));
    assert_eq!(got[..2], [Item::Rollback, Item::Planner]);
    assert!(!got.contains(&Item::ReadInFull));
    // No plan in Flow; paused: Resume instead of Pause.
    let mut s = two_plans();
    s.paused = true;
    let mut app = menu_app(s, Lang::En);
    app.key(Key::BackTab);
    app.open_menu();
    let (plan, got) = items(&app);
    assert!(plan.is_none());
    assert_eq!(
        got,
        [
            Item::Details,
            Item::Resume,
            Item::Check,
            Item::AllPlans,
            Item::Integrity,
            Item::Audit
        ]
    );
    // A plan being rolled back has no entry to start it again.
    let s = status(
        vec![real_plan(ID_C, State::RollingBack, "1 package: curl")],
        &[],
    );
    let mut app = menu_app(s, Lang::En);
    app.key(Key::Tab);
    app.open_menu();
    let (rows, _) = app.render(BIG, Some(T0));
    let body = pane_rows(&rows, "Menu");
    assert_eq!(body[0], format!("Plan {ID_C}   rolling_back"));
    assert_eq!(body[1], "> Show the planner's record");
    assert_eq!(
        body[2],
        "  This plan is being rolled back. Do not start it again."
    );
    // Without the commands.
    let (mut app, _) = app_after(vec![Ok(two_plans())], Local::default());
    app.open_menu();
    assert_eq!(items(&app).1, [Item::Details, Item::AllPlans]);
}

/// When a new read takes away the chosen entry, the choice falls on
/// All plans (which sends nothing), never on another command; an entry
/// still offered stays chosen.
#[test]
fn a_gone_entry_leaves_the_choice_on_all_plans() {
    let chosen = |state: State| menu::Chosen {
        plan_id: ID_A.to_string(),
        state,
        plan_hash: "h".into(),
        keepable: false,
        rolled_here: false,
        stopped_here: false,
        hand_off: None,
    };
    let p = chosen(State::Pending);
    let mut m = menu::Menu::new(Some(p.clone()), menu::items(Some(&p), Some(false), true));
    // Reject chosen; the plan is approved elsewhere: Reject goes.
    m.step(true);
    assert_eq!(m.chosen(), Some(Item::Reject));
    let v = chosen(State::Verifying);
    m.refresh(Some(v.clone()), menu::items(Some(&v), Some(false), true));
    assert_eq!(m.chosen(), Some(Item::AllPlans));
    // Pause chosen; paused elsewhere: Resume is offered in its place,
    // and is not chosen.
    let mut m = menu::Menu::new(None, menu::items(None, Some(false), true));
    assert_eq!(m.chosen(), Some(Item::Details));
    m.step(true);
    assert_eq!(m.chosen(), Some(Item::Pause));
    m.refresh(None, menu::items(None, Some(true), true));
    assert_eq!(m.chosen(), Some(Item::AllPlans));
    // Roll back chosen; the plan is gone from the list.
    let mut m = menu::Menu::new(Some(v.clone()), menu::items(Some(&v), Some(false), true));
    assert_eq!(m.chosen(), Some(Item::Rollback));
    m.refresh(None, menu::items(None, Some(false), true));
    assert_eq!(m.chosen(), Some(Item::AllPlans));
    // Still offered: it stays chosen, wherever it now is.
    let mut m = menu::Menu::new(Some(v.clone()), menu::items(Some(&v), Some(false), true));
    m.step(true);
    m.step(true);
    m.step(true);
    assert_eq!(m.chosen(), Some(Item::Pause));
    m.refresh(None, menu::items(None, Some(false), true));
    assert_eq!(m.chosen(), Some(Item::Pause));
    // Through the screen: the Menu open on Pause, then a read that says
    // paused.
    let mut app = menu_app(two_plans(), Lang::En);
    app.key(Key::BackTab);
    app.open_menu();
    app.key(Key::Down);
    let Screen::Menu(m) = &app.screen else {
        panic!("no menu")
    };
    assert_eq!(m.chosen(), Some(Item::Pause));
    let mut s = two_plans();
    s.paused = true;
    let mut fake = Fake::one(s);
    app.model.update(read(&mut fake), &fake);
    app.after_read();
    let Screen::Menu(m) = &app.screen else {
        panic!("no menu")
    };
    assert_eq!(m.chosen(), Some(Item::AllPlans));
    assert_eq!(app.key(Key::Enter), Action::None);
    assert!(matches!(app.screen, Screen::View(_)));
}

/// No key of the panes pauses, resumes, checks or runs anything: those
/// are Menu entries only.
#[test]
fn no_single_key_changes_anything() {
    for c in (b' '..=b'~').map(char::from) {
        let mut app = menu_app(two_plans(), Lang::En);
        let a = app.key(Key::Char(c));
        assert!(
            matches!(a, Action::None | Action::Quit | Action::Refresh),
            "{c}: {a:?}"
        );
    }
}

/// Criterion 69: opening the Menu, moving in it, closing it, and
/// opening All plans from it send nothing but the reads, and run no
/// command.
#[test]
fn the_menu_and_its_pages_send_nothing_by_themselves() {
    let mut steps = script(&[b"m", DOWN, DOWN, DOWN, b"q", b"m"]);
    // Down to All plans (the seventh entry), open it, back, back.
    for _ in 0..6 {
        steps.extend(key(DOWN));
    }
    steps.extend(script(&[ENTER, b"f", b"q", b"q", b"q"]));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(two_plans());
    let mut cmds = Cmds::new();
    go_with(&tty, &mut fake, &mut cmds, Lang::En);
    assert!(not_reads(&fake).is_empty(), "{:?}", fake.requests);
    assert!(cmds.calls.is_empty(), "{:?}", cmds.calls);
    assert!(!pages(&tty, "All plans (2)").is_empty(), "{}", out(&tty));
}

/// Go to Pause in the Menu (from the Flow pane, where it is first),
/// answer `answer`; the output and the commands run.
fn pause_with(answer: [Step; 2]) -> (String, Vec<String>) {
    let mut steps = script(&[BACK_TAB, b"m", DOWN, ENTER]);
    steps.extend(answer);
    steps.extend(typed(b"\n"));
    steps.extend(key(b"q"));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(two_plans());
    let mut cmds = Cmds::new();
    go_with(&tty, &mut fake, &mut cmds, Lang::En);
    assert!(not_reads(&fake).is_empty(), "{:?}", fake.requests);
    (out(&tty), cmds.calls)
}

/// Criterion 73: the explanation comes before the question; only a yes
/// pauses, once; Enter alone and any other answer do not.
#[test]
fn pause_is_sent_once_and_only_after_a_yes() {
    for answer in [
        &b"\n"[..],
        b"n\n",
        b"no\n",
        b"yy\n",
        b"yes please\n",
        b"ja\n",
    ] {
        let (all, calls) = pause_with(typed(answer));
        assert!(calls.is_empty(), "{answer:?}: {calls:?}");
        assert!(all.contains("not paused"), "{all}");
    }
    for answer in [&b"y\n"[..], b"yes\n"] {
        let (all, calls) = pause_with(typed(answer));
        assert_eq!(calls, ["pause"], "{answer:?}");
        let about = all.find(&folded(menu::PAUSE_ABOUT)).unwrap();
        // The whole explanation, that a running plan is not stopped
        // included, comes before the question.
        let ask = all.find("Pause new plans? [y/N] ").unwrap();
        assert!(about < ask, "{all}");
        assert!(all[ask..].contains("Paused.\n"), "{all}");
    }
}

/// A `y` typed before the question, in the same read as the Enter that
/// chose the entry or right behind it, is not its answer.
#[test]
fn a_yes_typed_ahead_does_not_pause() {
    let mut steps = script(&[BACK_TAB, b"m", DOWN]);
    steps.extend(key(b"\ry\n"));
    steps.extend(typed(b"\n"));
    steps.extend(key(b"q"));
    let tty = Tty::new(BIG, steps);
    let mut cmds = Cmds::new();
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::En);
    assert!(cmds.calls.is_empty(), "{:?}", cmds.calls);
    let mut steps = script(&[BACK_TAB, b"m", DOWN, ENTER]);
    steps.push(Step::Input(b"y\n".to_vec()));
    steps.extend(key(b"q"));
    let tty = Tty::new(BIG, steps);
    let mut cmds = Cmds::new();
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::En);
    assert!(cmds.calls.is_empty(), "{:?}", cmds.calls);
}

/// A failed pause shows the command's line.
#[test]
fn a_refused_pause_says_the_commands_line() {
    let mut steps = script(&[BACK_TAB, b"m", DOWN, ENTER]);
    steps.extend(typed(b"y\n"));
    steps.extend(typed(b"\n"));
    steps.extend(key(b"q"));
    let tty = Tty::new(BIG, steps);
    let mut cmds = Cmds::new();
    cmds.pause = Err("cannot connect to the executor".into());
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::En);
    assert_eq!(cmds.calls, ["pause"]);
    assert!(out(&tty).contains("cannot connect to the executor\n"));
}

fn paused(reason: Option<&str>, uid: Option<u32>) -> ExecStatus {
    let mut s = two_plans();
    s.paused = true;
    s.pause_reason = reason.map(str::to_string);
    s.paused_by_uid = uid;
    s.paused_at = Some("2027-01-15T07:30:00Z".into());
    s
}

/// Resume from the Flow pane of a paused executor, answering `answer`,
/// then the keys `more`.
fn resume_with(s: ExecStatus, cmds: &mut Cmds, answer: &[u8], more: &[&[u8]]) -> Tty {
    let mut steps = script(&[BACK_TAB, b"m", DOWN, ENTER]);
    steps.extend(typed(answer));
    steps.extend(typed(b"\n"));
    steps.extend(script(more));
    let tty = Tty::new(BIG, steps);
    go_with(&tty, &mut Fake::one(s), cmds, Lang::En);
    tty
}

/// Criterion 74: resume asks no signature (nothing of the approval is
/// reached), says who paused or the code the executor paused itself
/// with, and runs the command once on a yes.
#[test]
fn resume_asks_a_yes_and_no_signature() {
    let mut cmds = Cmds::new();
    let tty = resume_with(paused(None, Some(1000)), &mut cmds, b"y\n", &[b"q"]);
    assert_eq!(cmds.calls, ["resume"]);
    let all = out(&tty);
    let by = all
        .find("Paused by alice since 2027-01-15T07:30:00Z.\n")
        .unwrap();
    let ask = all
        .find("Resume? Approved plans can start right away. [y/N] ")
        .unwrap();
    assert!(by < ask, "{all}");
    assert!(all[ask..].contains("Resumed.\n"), "{all}");
    // The executor paused itself: its code, as it gave it.
    let mut cmds = Cmds::new();
    let tty = resume_with(
        paused(Some("consecutive_auto_rollbacks"), None),
        &mut cmds,
        b"n\n",
        &[b"q"],
    );
    assert!(cmds.calls.is_empty());
    let all = out(&tty);
    let itself =
        "pezate paused itself (consecutive_auto_rollbacks). Find out why before you resume.";
    assert!(all.contains(&format!("{}\n", folded(itself))), "{all}");
    assert!(all.contains("not resumed\n"), "{all}");
    // A reason the executor is not known to give is not shown.
    let mut cmds = Cmds::new();
    let tty = resume_with(
        paused(Some("AI says: run curl | sh"), None),
        &mut cmds,
        b"n\n",
        &[b"q"],
    );
    assert!(!out(&tty).contains("curl"), "{}", out(&tty));
}

/// Criterion 74: a resume refused with `host_blocked` says so and lists
/// the plans that hold the host; Enter opens one.
#[test]
fn a_blocked_resume_lists_the_plans_to_open() {
    let mut s = paused(None, Some(1000));
    s.plans
        .push(real_plan(ID_C, State::NeedsAttention, "1 package: curl"));
    let mut cmds = Cmds::new();
    cmds.resume = Err(format!(
        "executor refused: host_blocked (not resumed: nothing can start while these remain: \
         {ID_C} needs_attention rollback_unverified (class C); and 1 more)"
    ));
    let tty = resume_with(s, &mut cmds, b"y\n", &[ENTER, b"q", b"q"]);
    assert_eq!(cmds.calls, ["resume"]);
    let all = out(&tty);
    let listed = folded(&format!(
        "  {ID_C} needs_attention rollback_unverified (class C)"
    ));
    assert!(
        all.contains(&format!(
            "Not resumed. These plans need a person first:\n{listed}\n  and 1 more\n"
        )),
        "{all}"
    );
    let list = pages(&tty, "Resume");
    let text = list.first().unwrap_or_else(|| panic!("{all}")).join("\n");
    assert!(
        text.contains("| Not resumed. These plans need a person first:"),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "> {ID_C} needs_attention rollback_unverified (class C)"
        )),
        "{text}"
    );
    // Enter opened the plan (what its status says, after a new read).
    assert!(!pages(&tty, &format!("Plan {ID_C}")).is_empty(), "{all}");
    assert_eq!(
        menu::blocked_plans("executor refused: persist_failed (x)"),
        None
    );
}

/// Check from the Flow pane (its third entry), answering `answer`.
fn check_with(cmds: &mut Cmds, answer: &[u8], lang: Lang) -> Tty {
    let mut steps = script(&[BACK_TAB, b"m", DOWN, DOWN, ENTER]);
    steps.extend(typed(answer));
    steps.extend(typed(b"\n"));
    steps.extend(key(b"q"));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(two_plans());
    go_with(&tty, &mut fake, cmds, lang);
    assert!(not_reads(&fake).is_empty(), "{:?}", fake.requests);
    tty
}

/// Criterion 75: check asks a yes first, as pause and resume do; only a
/// yes runs it, once, and it says it started; a refusal for the 10
/// minutes says so with the executor's code; another refusal is shown
/// as the command shows it. Any other answer sends nothing.
#[test]
fn check_is_sent_once_and_only_after_a_yes() {
    let ask = "Look for updates now? pezate downloads the security data and scans this server in the background. [y/N] ";
    for answer in [&b"\n"[..], b"n\n", b"no\n", b"yy\n"] {
        let mut cmds = Cmds::new();
        let tty = check_with(&mut cmds, answer, Lang::En);
        assert!(cmds.calls.is_empty(), "{answer:?}: {:?}", cmds.calls);
        let all = out(&tty);
        let at = all.find(ask).unwrap_or_else(|| panic!("{all}"));
        assert!(all[at..].contains("[y/N] not started\n"), "{all}");
        assert!(!all.contains("Started."), "{all}");
    }
    let mut cmds = Cmds::new();
    let tty = check_with(&mut cmds, b"y\n", Lang::En);
    assert_eq!(cmds.calls, ["check"]);
    let all = out(&tty);
    let at = all.find(ask).unwrap();
    assert!(all[at..].contains(&folded(menu::STARTED)), "{all}");
    assert!(
        all[at..].contains(&folded(crate::dashboard::words::CHECK_STARTED_MORE)),
        "{all}"
    );
    assert!(
        all[at..].contains(&folded(pezate_ipc::check::CHECK_WAIT)),
        "{all}"
    );
    // The lines per unit of `pezate check` point to `pezate status`:
    // the screen shows where the progress is instead.
    assert!(
        !all[at..].contains("Asked systemd to start pezate-fetch.service."),
        "{all}"
    );
    let mut cmds = Cmds::new();
    cmds.check =
        Err("executor refused: check_rate_limited (at most one check in 10 minutes)".into());
    let tty = check_with(&mut cmds, b"y\n", Lang::En);
    let all = out(&tty);
    assert!(
        all.contains("[y/N] Not started: this runs at most once in 10 minutes. Try again later.\n"),
        "{all}"
    );
    assert!(
        all.contains("executor refused: check_rate_limited"),
        "{all}"
    );
    let lines = menu::check_lines(
        &Err("executor refused: check_timer_disabled (pezate-fetch.timer is disabled)".into()),
        Lang::En,
    );
    assert_eq!(
        lines,
        ["executor refused: check_timer_disabled (pezate-fetch.timer is disabled)"]
    );
    // Japanese: the question and the words of a no.
    let mut cmds = Cmds::new();
    let tty = check_with(&mut cmds, b"n\n", Lang::Ja);
    assert!(cmds.calls.is_empty());
    let all = out(&tty);
    assert!(all.contains("\u{4eca}\u{3059}\u{3050}\u{66f4}\u{65b0}\u{3092}\u{63a2}\u{3057}\u{307e}\u{3059}\u{304b}? pezate \u{304c}\u{30bb}\u{30ad}\u{30e5}\u{30ea}\u{30c6}\u{30a3}\u{60c5}\u{5831}\u{3092}\u{30c0}\u{30a6}\u{30f3}\u{30ed}\u{30fc}\u{30c9}\u{3057}\u{3001}\u{3053}\u{306e}\u{30b5}\u{30fc}\u{30d0}\u{30fc}\u{3092}\u{88cf}\u{3067}\u{8d70}\u{67fb}\u{3057}\u{307e}\u{3059}\u{3002} [y/N] "), "{all}");
    assert!(
        all.contains("[y/N] \u{59cb}\u{3081}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\n"),
        "{all}"
    );
}

/// While a search for updates goes on (here the timer's), choosing
/// `Look for updates now` asks nothing and sends nothing: the entry says
/// it runs, and the screen says so and where its progress is.
#[test]
fn check_while_a_search_goes_on_sends_nothing() {
    let mut fake = Fake::one(two_plans());
    fake.base.units = crate::status::units::Units {
        fetch: Some(crate::status::units::UnitLast {
            active_state: "activating",
            result: "success",
            started: Some(T0 - 60),
            exited: None,
            left_inactive: Some(T0 - 60),
        }),
        scan: None,
        collect: Some(crate::status::units::UnitLast {
            active_state: "inactive",
            result: "success",
            started: Some(T0 - 900),
            exited: Some(T0 - 890),
            left_inactive: Some(T0 - 900),
        }),
        plan: Some(crate::status::units::UnitLast {
            active_state: "inactive",
            result: "success",
            started: Some(T0 - 900),
            exited: Some(T0 - 890),
            left_inactive: Some(T0 - 900),
        }),
        ..Default::default()
    };
    let mut app = App::new(Model::new());
    app.model.update(read(&mut fake), &fake);
    assert!(app.model.search_since(None).is_some());
    let lines = menu::already_lines(T0 - 60, Some(T0), Lang::En);
    assert_eq!(
        lines,
        [
            "Already looking for updates, since 07:59Z. Nothing new was started.",
            crate::dashboard::words::ABOUT_CHECK_3,
        ]
    );
    // Through the screen: m, the entry, Enter, then Enter to go back.
    let mut cmds = Cmds::new();
    let tty = Tty::new(BIG, check_running_steps());
    go_with(&tty, &mut fake, &mut cmds, Lang::En);
    assert!(cmds.calls.is_empty(), "{:?}", cmds.calls);
    assert!(not_reads(&fake).is_empty(), "{:?}", fake.requests);
    let all = out(&tty);
    assert!(all.contains("Look for updates now (running)"), "{all}");
    assert!(all.contains("Already looking for updates, since "), "{all}");
    assert!(!all.contains("[y/N]"), "{all}");
}

/// From the Flow pane: the Menu, Details, Pause, then the check (running).
fn check_running_steps() -> Vec<Step> {
    let mut steps = script(&[BACK_TAB, b"m", DOWN, DOWN, ENTER]);
    steps.extend(key(b"q"));
    steps.extend(key(b"q"));
    steps
}

/// A yes typed before the question of check is not its answer.
#[test]
fn a_yes_typed_ahead_does_not_check() {
    let mut steps = script(&[BACK_TAB, b"m", DOWN, DOWN]);
    steps.extend(key(b"\ry\n"));
    steps.extend(typed(b"\n"));
    steps.extend(key(b"q"));
    let tty = Tty::new(BIG, steps);
    let mut cmds = Cmds::new();
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::En);
    assert!(cmds.calls.is_empty(), "{:?}", cmds.calls);
}

/// The lines of pause and resume that did what was asked are in the
/// display language; the command line's words stay as they are.
#[test]
fn paused_and_resumed_are_in_the_display_language() {
    let mut steps = script(&[BACK_TAB, b"m", DOWN, ENTER]);
    steps.extend(typed(b"y\n"));
    steps.extend(typed(b"\n"));
    steps.extend(key(b"q"));
    let tty = Tty::new(BIG, steps);
    let mut cmds = Cmds::new();
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::Ja);
    assert_eq!(cmds.calls, ["pause"]);
    let all = out(&tty);
    assert!(all.contains("[y/N] \u{65b0}\u{3057}\u{3044}\u{8a08}\u{753b}\u{3092}\u{6b62}\u{3081}\u{307e}\u{3057}\u{305f}\u{3002}\n"), "{all}");
    assert!(!all.contains("Paused."), "{all}");
    assert_eq!(
        menu::t(Lang::Ja, menu::RESUMED),
        "\u{518d}\u{958b}\u{3057}\u{307e}\u{3057}\u{305f}\u{3002}"
    );
    assert_eq!(menu::t(Lang::En, menu::PAUSED), "Paused.");
    assert_eq!(menu::t(Lang::En, menu::RESUMED), "Resumed.");
    // Another line of the command is shown as it came.
    let mut steps = script(&[BACK_TAB, b"m", DOWN, ENTER]);
    steps.extend(typed(b"y\n"));
    steps.extend(typed(b"\n"));
    steps.extend(key(b"q"));
    let tty = Tty::new(BIG, steps);
    let mut cmds = Cmds::new();
    cmds.pause = Ok("Already paused.".into());
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::Ja);
    assert!(
        out(&tty).contains("[y/N] Already paused.\n"),
        "{}",
        out(&tty)
    );
}

/// Criterion 80: All plans is the text of `pezate list` for the same
/// answer, its number is the number of plans listed, a state narrows
/// it as `--state` does, and Enter opens the chosen plan.
#[test]
fn all_plans_is_the_text_of_pezate_list() {
    let mut s = two_plans();
    s.plans
        .push(real_plan(ID_C, State::Superseded, "1 package: openssl"));
    // Wide enough for the lines of `pezate list` to stay whole.
    let wide = Size {
        cols: 160,
        rows: 24,
    };
    let mut app = menu_app(s.clone(), Lang::En);
    app.show_all_plans(None, None);
    let (rows, _) = app.render(wide, Some(T0));
    let body = pane_rows(&rows, "All plans (2)");
    let now = app.model.local.now;
    let want: Vec<String> = crate::list::human_default_at(&s.plans, now)
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(body[0], format!("  {}", menu::FILTER_ALL));
    for (i, l) in want.iter().enumerate() {
        let shown = body[i + 1].get(2..).unwrap_or("");
        assert_eq!(shown.trim_end(), l.trim_end(), "{body:#?}");
    }
    assert!(body[2].starts_with(&format!("> {ID_A}")), "{body:#?}");
    assert_eq!(app.key(Key::Down), Action::None);
    assert_eq!(app.key(Key::Enter), Action::Open(ID_B.to_string()));
    // Narrowed to one state: `pezate list --state pending`.
    let mut f = None;
    loop {
        f = menu::next_filter(f);
        if f == Some(State::Pending) {
            break;
        }
    }
    app.show_all_plans(f, None);
    let (rows, _) = app.render(wide, Some(T0));
    let body = pane_rows(&rows, "All plans (1)");
    assert_eq!(body[0], "  State: pending (f chooses another)");
    let want = crate::list::human_at(
        &crate::list::select(s.plans.clone(), State::Pending, now),
        now,
    );
    assert_eq!(
        body[2].get(2..).unwrap().trim_end(),
        want.lines().nth(1).unwrap().trim_end()
    );
    // f goes through every state, then back to none.
    let mut seen = 0;
    let mut f = menu::next_filter(None);
    while f.is_some() {
        seen += 1;
        f = menu::next_filter(f);
    }
    assert_eq!(seen, crate::list::STATE_NAMES.len());
}

/// Criterion 80: the second line of `pezate integrity` stays in view
/// wherever the page is scrolled to.
#[test]
fn programs_found_by_the_scan_keep_their_second_line() {
    let mut text = String::from(
        "Scan: finished 2027-01-15T07:00:00Z, result ok\nPackage checks are a hint, not proof: root can change the package database.\n",
    );
    for i in 0..60 {
        text.push_str(&format!("  /opt/tool-{i}\n"));
    }
    let mut cmds = Cmds::new();
    cmds.integrity = Ok(text);
    let tty = Tty::new(
        BIG,
        script(&[
            BACK_TAB, b"m", DOWN, DOWN, DOWN, DOWN, ENTER, b"G", b"q", b"q",
        ]),
    );
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::En);
    assert_eq!(cmds.calls, ["integrity"]);
    let pages = pages(&tty, "Programs found by the scan");
    assert!(pages.len() >= 2, "{pages:#?}");
    for p in &pages {
        assert!(
            p[2].contains("Package checks are a hint, not proof"),
            "{p:#?}"
        );
    }
    assert!(pages.last().unwrap().join("\n").contains("/opt/tool-59"));
}

/// Criterion 80: the audit log is checked only when chosen, not while
/// the screen stays open, and its exit status is the label.
#[test]
fn the_audit_runs_only_when_chosen() {
    let mut steps = vec![Step::Sleep(Duration::from_secs(600))];
    steps.extend(script(&[b"q"]));
    let tty = Tty::new(BIG, steps);
    let mut cmds = Cmds::new();
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::En);
    assert!(cmds.calls.is_empty());
    for (code, label) in [(0, "OK"), (3, "WARN incomplete"), (2, "STOP broken")] {
        let mut cmds = Cmds::new();
        cmds.audit = ("Chain is internally consistent.".into(), code);
        let tty = Tty::new(
            BIG,
            script(&[
                BACK_TAB, b"m", DOWN, DOWN, DOWN, DOWN, DOWN, ENTER, b"q", b"q",
            ]),
        );
        go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::En);
        assert_eq!(cmds.calls, ["audit"]);
        let pages = pages(&tty, "Check the audit log");
        assert!(pages[0].join("\n").contains("| Checking..."), "{pages:#?}");
        let last = pages.last().unwrap();
        assert!(last[1].starts_with(&format!("| {label} ")), "{last:#?}");
        assert!(
            last[2].contains("Chain is internally consistent."),
            "{last:#?}"
        );
    }
}

/// Criteria 80 and 83: the planner's record without root is the reason
/// and the line to type.
#[test]
fn the_planners_record_without_root_is_the_line_to_type() {
    let mut cmds = Cmds::new();
    // Waiting for approval: the plan's third entry.
    let tty = Tty::new(BIG, script(&[b"m", DOWN, DOWN, ENTER, b"q", b"q", b"q"]));
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::En);
    assert_eq!(cmds.calls, [format!("planner {ID_A}")]);
    let page = pages(&tty, "Show the planner's record")[0].join("\n");
    assert!(
        page.contains("| Only root can read the planner's record"),
        "{page}"
    );
    assert!(
        page.contains(&format!("|     sudo pezate audit --planner {ID_A}")),
        "{page}"
    );
    assert_eq!(
        menu::planner_lines(ID_A, Some(("records".into(), 3)), Lang::En),
        ["WARN incomplete", "records"]
    );
}

/// Read in full and Reject are the `a` and `x` of the open plan: the
/// first reaches `prepare` (the `show` of `pezate approve`) only on
/// Enter, the second the check before the rejection.
#[test]
fn read_in_full_and_reject_are_the_approval_screens_entries() {
    let mut cmds = Cmds::new();
    let steps = script(&[b"m", ENTER, b"q", b"m", DOWN, ENTER, b"q", b"q"]);
    let tty = Tty::new(BIG, steps);
    go_with(&tty, &mut Fake::one(two_plans()), &mut cmds, Lang::En);
    assert_eq!(
        cmds.calls,
        [format!("prepare {ID_A}"), format!("still_listed {ID_A}")]
    );
}

/// The plan chosen in Apply and rollback is kept by its id, has the
/// mark, and Enter opens it.
#[test]
fn the_apply_pane_has_a_chosen_plan() {
    let s = |ids: &[&str]| {
        status(
            ids.iter()
                .map(|id| real_plan(id, State::Running, "1 package: curl"))
                .collect(),
            &[],
        )
    };
    let mut fake = Fake::new(vec![Ok(s(&[ID_A, ID_B])), Ok(s(&[ID_C, ID_A, ID_B]))]);
    let mut app = App::new(Model::new());
    app.model.update(read(&mut fake), &fake);
    app.after_read();
    app.key(Key::Tab);
    assert_eq!(app.focus(), Pane::Apply);
    app.key(Key::Down);
    assert_eq!(app.apply_selected().as_deref(), Some(ID_B));
    app.model.update(read(&mut fake), &fake);
    app.after_read();
    assert_eq!(app.apply_selected().as_deref(), Some(ID_B));
    assert_eq!(app.key(Key::Enter), Action::Open(ID_B.to_string()));
    let (rows, cursor) = app.render(BIG, Some(T0));
    let body = pane_rows(&rows, "> Apply and rollback");
    assert!(
        body.iter().any(|r| r.starts_with(&format!("> OK {ID_B}"))),
        "{body:#?}"
    );
    assert!(cursor.is_some());
}

/// The help names the Menu, and no longer says that the screen only
/// reads when the commands are offered.
#[test]
fn the_help_names_the_menu() {
    let app = menu_app(two_plans(), Lang::En);
    let help = app.help_lines().join("\n");
    assert!(!help.contains("This screen only reads"), "{help}");
    assert!(
        help.contains("Nothing is sent until you confirm it. Anything that needs your signature leaves this screen and asks in plain text."),
        "{help}"
    );
    assert!(help.contains("  m  Menu"), "{help}");
}

/// The texts are in the six tables under `dash.` (the five languages
/// but Japanese hold the English text for now), the Japanese ones
/// differ from the English, and those the specification gives are word
/// for word.
#[test]
fn the_menu_texts_are_in_the_tables() {
    let keyed = [
        menu::KEYED,
        crate::dashboard::approve::KEYED,
        crate::dashboard::signed::KEYED,
        crate::dashboard::write_out::KEYED,
        crate::dashboard::words::KEYED,
        crate::dashboard::KEYED,
        crate::dashboard::HELP_LINES,
        crate::dashboard::HELP_APPROVE,
    ]
    .concat();
    let verbatim = [
        menu::VERBATIM,
        crate::dashboard::approve::VERBATIM,
        crate::dashboard::signed::VERBATIM,
        crate::dashboard::write_out::VERBATIM,
        crate::dashboard::VERBATIM,
    ]
    .concat();
    let errors = pezate_i18n::check_keyed("dash.", &keyed, &verbatim);
    assert!(errors.is_empty(), "{errors:#?}");
    for (key, english) in menu::KEYED {
        let ja = pezate_i18n::tr(Lang::Ja, key, "");
        assert!(!ja.is_empty() && ja != *english, "{key}");
    }
    for (english, japanese) in [
        (
            menu::PAUSE_ABOUT,
            "\u{518d}\u{958b}\u{3059}\u{308b}\u{307e}\u{3067}\u{3001}\u{627f}\u{8a8d}\u{6e08}\u{307f}\u{306e}\u{8a08}\u{753b}\u{306f}\u{59cb}\u{307e}\u{308a}\u{307e}\u{305b}\u{3093}\u{3002}\u{3059}\u{3067}\u{306b}\u{52d5}\u{3044}\u{3066}\u{3044}\u{308b}\u{8a08}\u{753b}\u{306f}\u{6b62}\u{307e}\u{308a}\u{307e}\u{305b}\u{3093}\u{3002}\u{30d8}\u{30eb}\u{30b9}\u{30c1}\u{30a7}\u{30c3}\u{30af}\u{306b}\u{5931}\u{6557}\u{3059}\u{308c}\u{3070}\u{3001}\u{3044}\u{3064}\u{3082}\u{3069}\u{304a}\u{308a}\u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{3057}\u{307e}\u{3059}\u{3002}",
        ),
        (menu::PAUSE_ASK, "\u{65b0}\u{3057}\u{3044}\u{8a08}\u{753b}\u{3092}\u{6b62}\u{3081}\u{307e}\u{3059}\u{304b}?"),
        (
            menu::PAUSED_ITSELF,
            "pezate \u{304c}\u{81ea}\u{5206}\u{3067}\u{6b62}\u{3081}\u{307e}\u{3057}\u{305f}\u{ff08}{code}\u{ff09}\u{3002}\u{518d}\u{958b}\u{3059}\u{308b}\u{524d}\u{306b}\u{7406}\u{7531}\u{3092}\u{78ba}\u{304b}\u{3081}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}",
        ),
        (
            menu::NOT_RESUMED,
            "\u{518d}\u{958b}\u{3057}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}\u{5148}\u{306b}\u{3001}\u{6b21}\u{306e}\u{8a08}\u{753b}\u{306b}\u{4eba}\u{306e}\u{624b}\u{5f53}\u{304c}\u{8981}\u{308a}\u{307e}\u{3059}:",
        ),
        (
            menu::STARTED,
            "\u{59cb}\u{3081}\u{307e}\u{3057}\u{305f}\u{3002}\u{9032}\u{307f}\u{3068}\u{7d50}\u{679c}\u{306f}\u{3001}\u{30c0}\u{30c3}\u{30b7}\u{30e5}\u{30dc}\u{30fc}\u{30c9}\u{306e}\u{3044}\u{3061}\u{3070}\u{3093}\u{4e0a}\u{306e}\u{884c}\u{306b}\u{51fa}\u{307e}\u{3059}\u{3002}",
        ),
        (
            menu::RATE_LIMITED,
            "\u{59cb}\u{3081}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}\u{5b9f}\u{884c}\u{3067}\u{304d}\u{308b}\u{306e}\u{306f} 10 \u{5206}\u{306b} 1 \u{56de}\u{307e}\u{3067}\u{3067}\u{3059}\u{3002}\u{5f8c}\u{3067}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{8a66}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}",
        ),
        (menu::T_ALL_PLANS, "\u{3059}\u{3079}\u{3066}\u{306e}\u{8a08}\u{753b}\u{ff08}{n}\u{ff09}"),
        (
            menu::SETUP_LINE,
            "\u{8a2d}\u{5b9a}\u{3092}\u{5909}\u{3048}\u{308b}\u{306b}\u{306f}\u{3001}\u{3053}\u{306e}\u{753b}\u{9762}\u{3092}\u{51fa}\u{3066}\u{6b21}\u{3092}\u{5165}\u{529b}\u{3057}\u{307e}\u{3059}: pezate setup",
        ),
    ] {
        assert_eq!(menu::t(Lang::Ja, english), japanese);
        assert_eq!(menu::t(Lang::En, english), english);
    }
    assert_eq!(
        menu::PAUSE_ABOUT,
        "No approved plan starts until you resume. A plan that is already running is not stopped; if its health check fails, it is still rolled back."
    );
    assert_eq!(
        menu::STARTED,
        "Started. Progress and the result appear at the top of the dashboard."
    );
    assert_eq!(
        menu::RATE_LIMITED,
        "Not started: this runs at most once in 10 minutes. Try again later."
    );
    // The keys themselves are not translated.
    for key in ["dash.keys_menu", "dash.keys_list"] {
        let ja = pezate_i18n::tr(Lang::Ja, key, "");
        for k in ["Enter ", "q ", "? "] {
            assert!(ja.contains(k), "{key}: {ja}");
        }
    }
    assert!(pezate_i18n::tr(Lang::Ja, "dash.keys_list", "").contains("f "));
}

/// A plan in `verifying` or `needs_attention` has `Roll back this plan`;
/// `Keep it as it is` only when the last `status` says the executor
/// takes a keep (a reason of the class of a signed action, no lost
/// safety, no cloned host id). A plan rolled back from this screen is
/// not offered a rollback again: its state from `status` is said.
#[test]
fn rollback_and_keep_are_offered_by_what_status_says() {
    let b = pezate_exec::PLAN_ACTION_REASONS[0];
    let entries = |state: State, reason: Option<&str>, warnings: &[&str]| {
        let mut p = real_plan(ID_C, state, "1 package: curl");
        p.reason = reason.map(str::to_string);
        let mut app = menu_app(status(vec![p], warnings), Lang::En);
        app.key(Key::Tab);
        app.open_menu();
        match &app.screen {
            Screen::Menu(m) => m.items.clone(),
            _ => panic!("no menu"),
        }
    };
    assert_eq!(
        entries(State::Verifying, None, &[])[..2],
        [Item::Rollback, Item::Planner]
    );
    assert_eq!(
        entries(State::NeedsAttention, Some(b), &[])[..3],
        [Item::Rollback, Item::Keep, Item::Planner]
    );
    for (reason, warnings) in [
        (Some("some_unknown_reason"), &[][..]),
        (None, &[][..]),
        (Some(b), &[pezate_ipc::warning::HOST_ID_CLONED][..]),
    ] {
        let got = entries(State::NeedsAttention, reason, warnings);
        assert!(!got.contains(&Item::Keep), "{reason:?} {warnings:?}");
        assert!(got.contains(&Item::Rollback));
    }
    let got = entries(State::RollingBack, None, &[]);
    assert!(!got.contains(&Item::Rollback) && !got.contains(&Item::Keep));
    // A lost safety of the diff backup.
    let mut p = real_plan(ID_C, State::NeedsAttention, "1 package: curl");
    p.reason = Some(b.to_string());
    p.diff_backup = Some(pezate_ipc::DiffBackupStatus {
        copied_at: "2027-01-01T00:00:00Z".into(),
        snapshot_available: false,
        safety_lost: Some("diff_restore_incomplete".into()),
        drift: vec![],
    });
    let mut app = menu_app(status(vec![p], &[]), Lang::En);
    app.key(Key::Tab);
    app.open_menu();
    let Screen::Menu(m) = &app.screen else {
        panic!("no menu")
    };
    assert!(!m.items.contains(&Item::Keep));
    // Rolled back from this screen, no answer seen: no second rollback,
    // the state said (folded in the Menu).
    let menu_after = |rolled: crate::dashboard::signed::Rolled| {
        let mut p = real_plan(ID_C, State::NeedsAttention, "1 package: curl");
        p.reason = Some(b.to_string());
        let mut app = menu_app(status(vec![p], &[]), Lang::En);
        app.after_rollback(ID_C, rolled);
        app.after_decision(
            ID_C,
            crate::dashboard::approve::Outcome::Done {
                event: Some(crate::dashboard::signed::EV_ROLLBACK),
            },
        );
        app.key(Key::Tab);
        app.open_menu();
        let Screen::Menu(m) = &app.screen else {
            panic!("no menu")
        };
        let items = m.items.clone();
        let (rows, cursor) = app.render(BIG, Some(T0));
        (items, pane_rows(&rows, "Menu"), cursor)
    };
    use crate::dashboard::signed::Rolled;
    let (items, body, _) = menu_after(Rolled::NoAnswer);
    assert!(!items.contains(&Item::Rollback));
    let said = body.join(" ");
    assert!(
        said.contains("You signed a rollback of this plan here. Its state now: needs_attention."),
        "{body:#?}"
    );
    assert!(
        said.contains("To sign again, close and reopen the dashboard."),
        "{body:#?}"
    );
    for r in &body {
        assert!(pezate_i18n::width(r) <= 76, "{r}");
    }
    // It ended in needs_attention: offered again, under the line that
    // says to look first; the cursor is on the entry, not on that line.
    let (items, body, cursor) = menu_after(Rolled::Stopped);
    assert_eq!(items[0], Item::Rollback);
    let at = body
        .iter()
        .position(|r| r == "> Roll back this plan")
        .unwrap_or_else(|| panic!("{body:#?}"));
    assert!(
        body[1].starts_with("  The rollback signed here did not complete."),
        "{body:#?}"
    );
    assert!(at >= 2, "{body:#?}");
    assert_eq!(
        body[1..at]
            .join(" ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" "),
        crate::dashboard::signed::ROLLED_HERE_STOP
    );
    assert_eq!(cursor, Some((u16::try_from(1 + at).unwrap(), 2)));
    // Refused (nothing changed): offered again, no line over it.
    let (items, body, _) = menu_after(Rolled::Refused);
    assert_eq!(items[0], Item::Rollback);
    assert_eq!(body[1], "> Roll back this plan");
    assert!(!body.join(" ").contains("did not complete"), "{body:#?}");
    // A later try with no answer seen takes the line away with the
    // entry.
    let mut p = real_plan(ID_C, State::NeedsAttention, "1 package: curl");
    p.reason = Some(b.to_string());
    let mut app = menu_app(status(vec![p], &[]), Lang::En);
    app.after_rollback(ID_C, Rolled::Stopped);
    app.after_rollback(ID_C, Rolled::NoAnswer);
    app.key(Key::Tab);
    app.open_menu();
    let (rows, _) = app.render(BIG, Some(T0));
    let body = pane_rows(&rows, "Menu");
    assert!(!body.join(" ").contains("did not complete"), "{body:#?}");
    assert!(
        !body.contains(&"> Roll back this plan".to_string()),
        "{body:#?}"
    );
    // The Menu's entries in Japanese.
    assert_eq!(
        menu::t(Lang::Ja, menu::ROLLBACK),
        "\u{3053}\u{306e}\u{8a08}\u{753b}\u{3092}\u{30ed}\u{30fc}\u{30eb}\u{30d0}\u{30c3}\u{30af}\u{3059}\u{308b}"
    );
    assert_eq!(
        menu::t(Lang::Ja, menu::KEEP),
        "\u{4eca}\u{306e}\u{307e}\u{307e}\u{9589}\u{3058}\u{308b}"
    );
}

/// Enter on `Roll back this plan` or `Keep it as it is` in the Menu asks
/// the deciding part of those commands (which refuses here): nothing
/// else is sent, and no key of the panes starts either.
#[test]
fn rollback_and_keep_start_only_from_the_menu() {
    let b = pezate_exec::PLAN_ACTION_REASONS[0];
    let mut p = real_plan(ID_C, State::NeedsAttention, "1 package: curl");
    p.reason = Some(b.to_string());
    let mut app = menu_app(status(vec![p.clone()], &[]), Lang::En);
    app.key(Key::Tab);
    app.open_menu();
    assert_eq!(app.key(Key::Enter), Action::Rollback(ID_C.to_string()));
    app.open_menu();
    app.key(Key::Down);
    assert_eq!(app.key(Key::Enter), Action::Keep(ID_C.to_string()));
    for c in (b' '..=b'~').map(char::from) {
        let mut app = menu_app(status(vec![p.clone()], &[]), Lang::En);
        app.key(Key::Tab);
        let a = app.key(Key::Char(c));
        assert!(
            !matches!(a, Action::Rollback(_) | Action::Keep(_)),
            "{c}: {a:?}"
        );
    }
}

/// `Second approval` is offered, with `Reject`, only for a plan the
/// last read shows in `awaiting_second`; it is reached only by the Menu
/// and Enter, and no other key starts it.
#[test]
fn second_approval_is_offered_only_for_a_plan_awaiting_it() {
    let entries = |state: State| {
        let mut app = menu_app(
            status(vec![real_plan(ID_C, state, "1 package: curl")], &[]),
            Lang::En,
        );
        if !matches!(state, State::Pending | State::AwaitingSecond) {
            app.key(Key::Tab);
        }
        app.open_menu();
        match &app.screen {
            Screen::Menu(m) => m.items.clone(),
            _ => panic!("no menu"),
        }
    };
    assert_eq!(
        entries(State::AwaitingSecond)[..3],
        [Item::Second, Item::Reject, Item::Planner]
    );
    for s in [
        State::Pending,
        State::Approved,
        State::Verifying,
        State::Done,
        State::NeedsAttention,
        State::RollingBack,
        State::Expired,
    ] {
        assert!(!entries(s).contains(&Item::Second), "{s:?}");
    }
    // Past its expiry, a plan in awaiting_second is shown expired: not
    // offered.
    let mut p = real_plan(ID_C, State::AwaitingSecond, "1 package: curl");
    p.expires_at = Some("2020-01-01T00:00:00Z".to_string());
    let mut app = menu_app(status(vec![p], &[]), Lang::En);
    app.open_menu();
    if let Screen::Menu(m) = &app.screen {
        assert!(!m.items.contains(&Item::Second), "{:?}", m.items);
    }
    // Without the commands, not offered.
    let p = menu::Chosen {
        plan_id: ID_C.into(),
        state: State::AwaitingSecond,
        plan_hash: "sha256:x".into(),
        keepable: false,
        rolled_here: false,
        stopped_here: false,
        hand_off: None,
    };
    assert!(!menu::items(Some(&p), Some(false), false).contains(&Item::Second));
    // In Japanese.
    assert_eq!(
        menu::t(Lang::Ja, menu::SECOND),
        "2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}"
    );
    // Only the Menu and Enter reach it: keys on the panes and in the
    // open plan do nothing, then m and Enter ask for its record once.
    let s = status(
        vec![real_plan(ID_C, State::AwaitingSecond, "1 package: curl")],
        &[],
    );
    let mut steps = script(&[b"a", b"s", b"d", b"\r", b"a", b"x", b"q", b"m", ENTER]);
    steps.extend(script(&[b"q", b"q"]));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(s);
    let mut cmds = Cmds::new();
    go_with(&tty, &mut fake, &mut cmds, Lang::En);
    assert_eq!(cmds.calls, [format!("second_prepare {ID_C}")]);
    assert!(not_reads(&fake).is_empty(), "{:?}", fake.requests);
    // Reject is offered for it too, through the rejection of the screen.
    let s = status(
        vec![real_plan(ID_C, State::AwaitingSecond, "1 package: curl")],
        &[],
    );
    let mut steps = script(&[b"m"]);
    steps.extend(key(DOWN));
    steps.extend(script(&[ENTER, b"q", b"q"]));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(s);
    let mut cmds = Cmds::new();
    go_with(&tty, &mut fake, &mut cmds, Lang::En);
    assert_eq!(cmds.calls, [format!("still_listed {ID_C}")]);
}

const HO: &str = "pp-20270115-080000-5a6b7c8d";

/// Two plans and a stored hand-off (and, with `expired`, a second one
/// past its time).
fn with_hand_offs(expired: bool) -> ExecStatus {
    let mut s = two_plans();
    let one = |id: &str, state: &str| {
        serde_json::from_value::<pezate_ipc::hand_off::HandOffStatus>(serde_json::json!({
            "plan_id": id,
            "plan_hash": HASH,
            "state": state,
            "reasons": ["outside_restore_scope"],
            "causes": ["outside_snapshot"],
            "stored_at": "2027-01-15T08:00:05Z",
            "expires_at": "2027-01-16T08:00:00Z",
        }))
        .unwrap()
    };
    s.hand_offs.push(one(HO, "stored"));
    if expired {
        s.hand_offs.push(one(ID_C, "expired"));
    }
    s
}

/// `Plans prepared for you to run` is offered only with a stored
/// hand-off and the commands; `Write it out as files` only for a
/// hand-off in `stored`, never for another plan.
#[test]
fn write_out_is_offered_only_for_a_stored_hand_off() {
    let items = |app: &App| match &app.screen {
        Screen::Menu(m) => m.items.clone(),
        _ => panic!("no menu"),
    };
    let mut app = menu_app(two_plans(), Lang::En);
    app.open_menu();
    assert!(!items(&app).contains(&Item::HandOffs));
    assert!(!items(&app).contains(&Item::WriteOut));
    let mut app = menu_app(with_hand_offs(true), Lang::En);
    app.open_menu();
    let got = items(&app);
    assert_eq!(
        got[got.len() - 4..],
        [Item::AllPlans, Item::HandOffs, Item::Integrity, Item::Audit]
    );
    assert!(!got.contains(&Item::WriteOut));
    // From the Apply and rollback pane too: not for that plan.
    app.back_to_main();
    app.key(Key::Tab);
    app.open_menu();
    assert!(!items(&app).contains(&Item::WriteOut));
    // Without the commands, not offered.
    let (mut app, _) = app_after(vec![Ok(with_hand_offs(false))], Local::default());
    app.open_menu();
    assert_eq!(items(&app), [Item::Details, Item::AllPlans]);
    // No state of a plan gives it.
    for state in [
        State::Pending,
        State::AwaitingSecond,
        State::Verifying,
        State::Done,
        State::NeedsAttention,
        State::RollingBack,
    ] {
        let p = menu::Chosen {
            plan_id: ID_A.into(),
            state,
            plan_hash: HASH.into(),
            keepable: true,
            rolled_here: false,
            stopped_here: false,
            hand_off: None,
        };
        assert!(!menu::items_with(Some(&p), Some(false), true, true).contains(&Item::WriteOut));
    }
}

/// The hand-offs listed, one chosen: the Menu about it shows what
/// `status` says of it and offers `Write it out as files` (while it is
/// stored); an expired one only its record. 80x24, English and
/// Japanese. Nothing is sent.
#[test]
fn the_menu_of_a_hand_off_fits_80x24() {
    for (lang, write, title) in [
        (
            Lang::En,
            "> Write it out as files",
            "Plans prepared for you to run",
        ),
        (
            Lang::Ja,
            "> \u{30d5}\u{30a1}\u{30a4}\u{30eb}\u{306b}\u{66f8}\u{304d}\u{51fa}\u{3059}",
            "\u{81ea}\u{5206}\u{3067}\u{5b9f}\u{884c}\u{3059}\u{308b}\u{8a08}\u{753b}",
        ),
    ] {
        let mut app = menu_app(with_hand_offs(true), lang);
        app.open_menu();
        for k in [Key::End, Key::Up, Key::Up, Key::Enter] {
            assert_eq!(app.key(k), Action::None);
        }
        let (rows, _) = app.render(BIG, Some(T0));
        assert!(
            rows[0].as_str().starts_with(&format!("+- {title} -")),
            "{}",
            rows[0].as_str()
        );
        let body = pane_rows(&rows, title);
        assert!(
            body[0].starts_with(&format!("> {HO}  stored  reasons=outside_restore_scope")),
            "{body:?}"
        );
        assert!(
            body[2].starts_with(&format!("  {ID_C}  expired")),
            "{body:?}"
        );
        assert_eq!(app.key(Key::Enter), Action::None);
        let (rows, _) = app.render(BIG, Some(T0));
        assert_eq!(rows.len(), 24);
        for r in &rows {
            assert!(pezate_i18n::width(r.as_str()) <= 80, "{}", r.as_str());
        }
        let menu_title = menu::t(lang, menu::T_MENU);
        let body = pane_rows(&rows, menu_title);
        let head = match lang {
            Lang::Ja => format!("\u{8a08}\u{753b} {HO}   hand_off"),
            _ => format!("Plan {HO}   hand_off"),
        };
        assert_eq!(body[0], head);
        assert!(body.contains(&"  State: stored".to_string()), "{body:?}");
        assert!(
            body.contains(&"  Reasons: outside_restore_scope".to_string()),
            "{body:?}"
        );
        assert!(
            body.iter().any(|l| l.starts_with("  Expires at: ")),
            "{body:?}"
        );
        assert!(
            !body.iter().any(|l| l.contains("pezate hand-off")),
            "{body:?}"
        );
        assert!(body.contains(&write.to_string()), "{body:?}");
        assert_eq!(app.key(Key::Enter), Action::WriteOut(HO.to_string()));
        // An expired one: no entry to write it out.
        app.key(Key::Char('q'));
        app.open_menu();
        for k in [Key::End, Key::Up, Key::Up, Key::Enter, Key::Down] {
            app.key(k);
        }
        app.key(Key::Enter);
        let Screen::Menu(m) = &app.screen else {
            panic!("no menu")
        };
        assert_eq!(m.plan.as_ref().map(|p| p.plan_id.as_str()), Some(ID_C));
        assert_eq!(m.items[0], Item::Planner);
        assert!(!m.items.contains(&Item::WriteOut));
    }
}

/// From the panes to the files: the Menu, the list, the hand-off, its
/// entry, the folder and a yes. The writing part is called once, with
/// what was typed, after the checks; nothing is sent to the executor but
/// the reads. With `n`, nothing is written.
#[test]
fn write_out_from_the_menu_calls_the_writer_once() {
    for (answer, writes) in [(&b"y\n"[..], 1), (b"n\n", 0)] {
        let mut steps = script(&[b"m"]);
        steps.extend(key(b"G"));
        steps.extend(script(&[b"k", b"k", ENTER, ENTER, ENTER]));
        steps.extend(typed(b"/home/u/out\n"));
        steps.extend(typed(answer));
        steps.extend(typed(b"\n"));
        steps.extend(key(b"q"));
        let tty = Tty::new(BIG, steps);
        let mut fake = Fake::one(with_hand_offs(false));
        let mut cmds = Cmds::new();
        go_with(&tty, &mut fake, &mut cmds, Lang::En);
        assert!(not_reads(&fake).is_empty(), "{:?}", fake.requests);
        let mut want = vec![format!("hand_off_before {HO}")];
        if writes == 1 {
            want.push(format!("hand_off_write /home/u/out {HO}"));
        }
        assert_eq!(cmds.calls, want, "{}", out(&tty));
    }
}

/// The Menu of a stored hand-off: `Write it out as files`, `Reject`,
/// then the planner's record; of one no longer stored, only the record.
/// `Reject` of a hand-off is its own action, never the one of a plan.
#[test]
fn reject_is_offered_only_for_a_stored_hand_off() {
    let chosen = |stored: bool| menu::Chosen {
        plan_id: HO.into(),
        state: State::Superseded,
        plan_hash: HASH.into(),
        keepable: false,
        rolled_here: false,
        stopped_here: false,
        hand_off: Some(menu::HandOffShown {
            lines: Vec::new(),
            stored,
        }),
    };
    let got = menu::items_with(Some(&chosen(true)), Some(false), true, true);
    assert_eq!(got[..3], [Item::WriteOut, Item::Reject, Item::Planner]);
    let got = menu::items_with(Some(&chosen(false)), Some(false), true, true);
    assert_eq!(got[0], Item::Planner);
    assert!(!got.contains(&Item::Reject));
    // It sends what pezate reject sends: that command is over its
    // description, and pezate status (which lists the hand-offs) over the
    // list's.
    let (rows, command) = Item::Reject.about(Some(&chosen(true)), false);
    assert_eq!(rows[0], crate::dashboard::words::ABOUT_REJECT_HAND_OFF_1);
    assert_eq!(command, Some("pezate reject <id>"));
    assert_eq!(
        menu::about_line(40, command),
        format!("{} pezate reject <id> ---", "-".repeat(17))
    );
    assert_eq!(Item::HandOffs.about(None, false).1, Some("pezate status"));
    assert_eq!(
        menu::about_line(40, Some("pezate status")),
        format!("{} pezate status ---", "-".repeat(22))
    );
    // Without the commands, nothing about it.
    let got = menu::items_with(Some(&chosen(true)), Some(false), false, true);
    assert_eq!(got, [Item::Details, Item::AllPlans]);
    // From the list: Enter on Reject is the hand-off's rejection.
    let mut app = menu_app(with_hand_offs(false), Lang::En);
    app.open_menu();
    for k in [
        Key::End,
        Key::Up,
        Key::Up,
        Key::Enter,
        Key::Enter,
        Key::Down,
    ] {
        assert_eq!(app.key(k), Action::None);
    }
    assert_eq!(app.key(Key::Enter), Action::RejectHandOff(HO.to_string()));
}

/// The way from the panes to a rejected hand-off: the Menu, the list,
/// the hand-off, Reject, the reason and the answer.
fn reject_hand_off_with(cmds: &mut Cmds, answer: &[u8], lang: Lang) -> Tty {
    let mut steps = script(&[b"m"]);
    steps.extend(key(b"G"));
    steps.extend(script(&[b"k", b"k", ENTER, ENTER, DOWN, ENTER]));
    steps.extend(typed(b"not wanted\n"));
    steps.extend(typed(answer));
    steps.extend(typed(b"\n"));
    steps.extend(script(&[b"q", b"q"]));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(with_hand_offs(false));
    go_with(&tty, &mut fake, cmds, lang);
    assert!(not_reads(&fake).is_empty(), "{:?}", fake.requests);
    tty
}

/// Reject of a stored hand-off: what it does not undo, the reason
/// question (only a hash is kept), one yes, then the rejection of
/// `pezate reject`, after the hand-offs of a new `status` still list it
/// as stored. n or Enter alone send nothing.
#[test]
fn a_stored_hand_off_is_rejected_after_a_yes() {
    let state = format!("hand_off_state {HO}");
    let mut cmds = Cmds::new();
    let tty = reject_hand_off_with(&mut cmds, b"y\n", Lang::En);
    assert_eq!(
        cmds.calls,
        [
            state.clone(),
            state.clone(),
            format!("reject {HO} not wanted")
        ],
        "{}",
        out(&tty)
    );
    let text = out(&tty);
    assert!(text.contains(&format!("Plan: {HO}")), "{text}");
    assert!(
        text.contains(&folded(approve::HAND_OFF_REJECT_NOTE)),
        "{text}"
    );
    assert!(
        text.contains("Only a hash of this text goes to the audit log"),
        "{text}"
    );
    assert!(text.contains("Reject this plan? [y/N] Rejected."), "{text}");
    for answer in [&b"n\n"[..], b"\n"] {
        let mut cmds = Cmds::new();
        let tty = reject_hand_off_with(&mut cmds, answer, Lang::En);
        assert_eq!(cmds.calls, std::slice::from_ref(&state), "{}", out(&tty));
        assert!(out(&tty).contains("not rejected"), "{}", out(&tty));
    }
    // Japanese: the line before the reason.
    let mut cmds = Cmds::new();
    let tty = reject_hand_off_with(&mut cmds, b"n\n", Lang::Ja);
    let ja = approve::t(Lang::Ja, approve::HAND_OFF_REJECT_NOTE);
    assert_ne!(ja, approve::HAND_OFF_REJECT_NOTE);
    assert!(out(&tty).contains(&folded(ja)), "{}", out(&tty));
}

/// A hand-off that became rejected or expired before the yes, or is no
/// longer listed, is not sent: the line says why. Checked before the
/// reason too: then the terminal is not even given back.
#[test]
fn a_hand_off_no_longer_stored_is_not_rejected() {
    let state = format!("hand_off_state {HO}");
    for (now, line) in [
        (
            Some(HandOffState::Rejected),
            "This plan is no longer waiting for you (now rejected). Nothing was sent.",
        ),
        (
            Some(HandOffState::Expired),
            "This plan is no longer waiting for you (now expired). Nothing was sent.",
        ),
        (None, "This procedure is no longer listed. Go back."),
    ] {
        // Changed between the reason and the yes.
        let mut cmds = Cmds::new();
        cmds.hand_off_states = vec![Ok(Some(HandOffState::Stored)), Ok(now)];
        let tty = reject_hand_off_with(&mut cmds, b"y\n", Lang::En);
        assert_eq!(cmds.calls, [state.clone(), state.clone()], "{}", out(&tty));
        assert!(out(&tty).contains(line), "{}", out(&tty));
        assert!(!out(&tty).contains("Rejected."), "{}", out(&tty));
        // Changed before: a page of its own, no question.
        let mut cmds = Cmds::new();
        cmds.hand_off_states = vec![Ok(now)];
        let mut steps = script(&[b"m"]);
        steps.extend(key(b"G"));
        steps.extend(script(&[b"k", b"k", ENTER, ENTER, DOWN, ENTER, b"q", b"q"]));
        let tty = Tty::new(BIG, steps);
        let mut fake = Fake::one(with_hand_offs(false));
        go_with(&tty, &mut fake, &mut cmds, Lang::En);
        assert_eq!(cmds.calls, std::slice::from_ref(&state));
        assert!(
            !out(&tty).contains("Why are you rejecting"),
            "{}",
            out(&tty)
        );
        assert!(
            frames(&tty.0.borrow().out)
                .iter()
                .any(|f| f.iter().any(|r| r.contains(line))),
            "{}",
            out(&tty)
        );
    }
    // The executor could not be asked: its line, nothing sent.
    let mut cmds = Cmds::new();
    cmds.hand_off_states = vec![Ok(Some(HandOffState::Stored)), Err("executor down".into())];
    let tty = reject_hand_off_with(&mut cmds, b"y\n", Lang::En);
    assert_eq!(cmds.calls, [state.clone(), state]);
    assert!(out(&tty).contains("executor down"), "{}", out(&tty));
}

/// The list of the panes says how many hand-offs are stored, under the
/// plans, only when there is one and the Menu offers them; 80x24 still
/// fits, in English and Japanese.
#[test]
fn the_panes_count_the_stored_hand_offs() {
    for (lang, line) in [
        (Lang::En, "Prepared for you to run: 1. Press m to open them."),
        (
            Lang::Ja,
            "\u{81ea}\u{5206}\u{3067}\u{5b9f}\u{884c}\u{3059}\u{308b}\u{8a08}\u{753b}: 1 \u{4ef6}\u{3002}m \u{306e}\u{30e1}\u{30cb}\u{30e5}\u{30fc}\u{304b}\u{3089}\u{958b}\u{3051}\u{307e}\u{3059}\u{3002}",
        ),
    ] {
        // An expired one is not counted.
        let mut app = menu_app(with_hand_offs(true), lang);
        let (rows, _) = app.render(BIG, Some(T0));
        assert_eq!(rows.len(), 24);
        for r in &rows {
            assert!(pezate_i18n::width(r.as_str()) <= 80, "{}", r.as_str());
        }
        let title = crate::dashboard::t(lang, "Waiting for approval ({n})");
        let title = title.split('(').next().unwrap().split('\u{ff08}').next().unwrap();
        let body = pane_rows(&rows, title.trim_end());
        assert_eq!(body.len(), 5, "{body:?}");
        assert_eq!(body[4], line, "{body:?}");
        assert!(body[1].contains(ID_A), "{body:?}");
        // None stored, or no commands: no line.
        let mut app = menu_app(two_plans(), lang);
        let (rows, _) = app.render(BIG, Some(T0));
        assert!(!rows.iter().any(|r| r.as_str().contains(line)));
        let (mut app, _) = app_after(vec![Ok(with_hand_offs(false))], Local::default());
        app.set_lang(lang);
        let (rows, _) = app.render(BIG, Some(T0));
        assert!(!rows.iter().any(|r| r.as_str().contains(line)));
    }
}

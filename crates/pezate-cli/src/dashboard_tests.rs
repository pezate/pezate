// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate dashboard` with a scripted terminal and a fake executor: no
//! socket, no file, no real executor.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::RefCell;
use std::collections::VecDeque;
use std::io;
use std::rc::Rc;
use std::time::{Duration, Instant};

use pezate_ipc::{AdminRequest, ExecStatus, PlanStatus, State};
use pezate_term::{Device, Size, Waited, TERMINAL_RESET};
use serde_json::{json, Value};

use super::*;

const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// 2027-01-15T08:00:00Z.
const T0: i64 = 1_800_000_000;

fn plan(id: &str, state: State) -> PlanStatus {
    serde_json::from_value(json!({
        "plan_id": id,
        "plan_hash": HASH,
        "state": state,
        "created_at": "2027-01-15T07:00:00Z",
        "expires_at": "2099-01-01T00:00:00Z",
        "summary": "1 package: openssl",
    }))
    .unwrap()
}

fn status(plans: Vec<PlanStatus>, warnings: &[&str]) -> ExecStatus {
    let mut s: ExecStatus = serde_json::from_value(json!({
        "version": "0.6.0",
        "host_id": "0".repeat(32),
        "paused": false,
        "log": {"file": "audit.jsonl", "seq": 7, "hash": HASH},
        "protection_level": "PL1",
    }))
    .unwrap();
    s.plans = plans;
    s.warnings = warnings.iter().map(|w| w.to_string()).collect();
    s
}

/// The fake executor: each `status` takes the next answer of the script
/// (the last one stays); `list` answers the plans of the current one.
/// Every request is recorded.
struct Fake {
    script: VecDeque<Result<ExecStatus, String>>,
    current: Result<ExecStatus, String>,
    requests: Vec<AdminRequest>,
    open: u32,
    most_open: u32,
    reads: i64,
    panic_at: Option<usize>,
    base: Local,
}

impl Fake {
    fn new(answers: Vec<Result<ExecStatus, String>>) -> Fake {
        let mut script: VecDeque<_> = answers.into();
        let current = script.pop_front().unwrap();
        Fake {
            script,
            current,
            requests: Vec::new(),
            open: 0,
            most_open: 0,
            reads: 0,
            panic_at: None,
            base: Local::default(),
        }
    }

    fn one(s: ExecStatus) -> Fake {
        Fake::new(vec![Ok(s)])
    }
}

impl Source for Fake {
    fn call(&mut self, req: &AdminRequest) -> Result<Value, String> {
        self.open += 1;
        self.most_open = self.most_open.max(self.open);
        self.requests.push(req.clone());
        if self.panic_at == Some(self.requests.len()) {
            panic!("the fake executor fails");
        }
        let answer = match req {
            AdminRequest::Status {} => {
                if self.requests.len() > 1 {
                    if let Some(next) = self.script.pop_front() {
                        self.current = next;
                    }
                }
                self.current
                    .clone()
                    .map(|s| serde_json::to_value(s).unwrap())
            }
            AdminRequest::List { state: None } => self
                .current
                .clone()
                .map(|s| serde_json::to_value(s.plans).unwrap()),
            other => panic!("the dashboard sent {other:?}"),
        };
        self.open -= 1;
        answer
    }

    fn local(&mut self) -> Local {
        self.reads += 1;
        Local {
            now: Some(T0 + 5 * self.reads),
            ..self.base.clone()
        }
    }

    fn name_of(&self, uid: u32) -> Option<String> {
        (uid == 1000).then(|| "alice".to_string())
    }
}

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
}

/// A scripted terminal: input and pauses in order; after the script,
/// the end of input.
#[derive(Clone)]
struct Tty(Rc<RefCell<Shared>>);

impl Tty {
    fn new(size: Size, script: Vec<Step>) -> Tty {
        Tty(Rc::new(RefCell::new(Shared {
            out: Vec::new(),
            raw: false,
            script: script.into(),
            base: Instant::now(),
            clock: Duration::ZERO,
            size,
        })))
    }

    fn at(&self) -> Instant {
        let s = self.0.borrow();
        s.base + s.clock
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
        // A read blocks until the input comes (in line form, no wait is
        // made before it): the pauses before it pass.
        while let Some(Step::Sleep(d)) = s.script.front() {
            let d = *d;
            s.clock += d;
            s.script.pop_front();
        }
        match s.script.pop_front() {
            Some(Step::Input(bytes)) => {
                let n = bytes.len().min(buf.len());
                buf[..n].copy_from_slice(&bytes[..n]);
                Ok(n)
            }
            _ => Ok(0),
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

const BIG: Size = Size { cols: 80, rows: 24 };

/// A key, after a pause long enough for it to be read alone.
fn key(bytes: &[u8]) -> [Step; 2] {
    [
        Step::Sleep(Duration::from_millis(200)),
        Step::Input(bytes.to_vec()),
    ]
}

fn script(parts: &[&[u8]]) -> Vec<Step> {
    parts.iter().flat_map(|p| key(p)).collect()
}

/// Run the dashboard on `tty` with `fake`; the device after it ended.
fn go(tty: &Tty, fake: &mut Fake, interval: u64) -> Tty {
    let first = read(fake);
    let clock = tty.clone();
    run(
        tty.clone(),
        fake,
        first,
        Duration::from_secs(interval),
        move || clock.at(),
    )
    .unwrap()
}

/// The screens drawn, each as its rows.
fn frames(out: &[u8]) -> Vec<Vec<String>> {
    let text = String::from_utf8_lossy(out).to_string();
    let mut frames = Vec::new();
    for f in text.split("\x1b[1;1H\x1b[K").skip(1) {
        let mut parts = f.split("\x1b[");
        let mut rows: Vec<String> = parts.next().map(str::to_string).into_iter().collect();
        rows.extend(
            parts
                .filter_map(|p| p.strip_prefix('K'))
                .map(str::to_string),
        );
        // The rows below the text are erased and empty.
        while rows.last().is_some_and(String::is_empty) {
            rows.pop();
        }
        frames.push(rows);
    }
    frames
}

fn last(tty: &Tty) -> Vec<String> {
    frames(&tty.0.borrow().out).pop().unwrap()
}

fn waiting_status() -> ExecStatus {
    status(
        vec![
            plan("pp-one", State::Pending),
            plan("pp-two", State::AwaitingSecond),
            plan("pp-done", State::Done),
        ],
        &["polkit_rules_outdated"],
    )
}

#[test]
fn eighty_by_twenty_four_shows_the_five_panes_and_the_keys() {
    let tty = Tty::new(BIG, script(&[b"q"]));
    let mut fake = Fake::one(waiting_status());
    go(&tty, &mut fake, 5);
    let rows = last(&tty);
    assert_eq!(rows.len(), 24, "{rows:#?}");
    for r in &rows {
        assert!(pezate_i18n::width(r) <= 80, "{r}");
    }
    let all = rows.join("\n");
    for title in [
        "Server",
        "Flow",
        "Waiting for approval (2)",
        "Apply and rollback",
        "Recent events (seen by this screen)",
    ] {
        assert!(all.contains(title), "{title}\n{all}");
    }
    assert!(rows[23].starts_with(" q Quit  Enter Open  Tab Pane  m Menu  ? Help"));
    assert!(
        rows[23].contains("updated 2027-01-15 08:00:05Z"),
        "{}",
        rows[23]
    );
    assert!(all.contains("pp-one"), "{all}");
    assert!(all.contains("pp-two"), "{all}");
}

#[test]
fn the_form_is_decided_from_the_top() {
    let small = [Size { cols: 79, rows: 24 }, Size { cols: 80, rows: 23 }];
    assert_eq!(form(false, true, Some("xterm"), Some(BIG)), Form::Live);
    let big = Size {
        cols: 200,
        rows: 60,
    };
    assert_eq!(form(false, true, Some("xterm"), Some(big)), Form::Live);
    // --plain, not a terminal, TERM unset, empty or dumb: the line form.
    for (plain, terminal, term) in [
        (true, true, Some("xterm")),
        (false, false, Some("xterm")),
        (false, true, None),
        (false, true, Some("")),
        (false, true, Some("dumb")),
    ] {
        assert_eq!(
            form(plain, terminal, term, Some(BIG)),
            Form::Lines { narrow: false },
            "{plain} {terminal} {term:?}"
        );
    }
    // Too small, or no size: the line form and the 80x24 line.
    for s in small.map(Some).into_iter().chain([None]) {
        assert_eq!(
            form(false, true, Some("xterm"), s),
            Form::Lines { narrow: true }
        );
    }
    // A pipe on a small terminal is still only the line form.
    assert_eq!(
        form(false, false, Some("xterm"), Some(small[0])),
        Form::Lines { narrow: false }
    );
}

/// The three sizes of the acceptance: too narrow, too low, and no size.
/// Each is the line form with its own line, and the line names the size
/// now, so the short side is plain in words; with no size there is no
/// advice to make the window larger.
#[test]
fn a_small_terminal_is_told_its_size_and_the_next_step() {
    use pezate_i18n::Lang;
    let narrow = Size { cols: 74, rows: 48 };
    let low = Size {
        cols: 100,
        rows: 20,
    };
    let zero = Size { cols: 0, rows: 0 };
    for s in [Some(narrow), Some(low), Some(zero), None] {
        assert_eq!(
            form(false, true, Some("xterm"), s),
            Form::Lines { narrow: true },
            "{s:?}"
        );
    }
    assert_eq!(
        small_line(Lang::En, Some(narrow)),
        "The terminal is 74 columns by 48 rows; the live view needs at least 80 by 24. \
         Make the window or pane larger and run pezate dashboard again."
    );
    assert_eq!(
        small_line(Lang::En, Some(low)),
        "The terminal is 100 columns by 20 rows; the live view needs at least 80 by 24. \
         Make the window or pane larger and run pezate dashboard again."
    );
    let unknown = "The terminal did not report its size; the live view needs at least 80 \
                   columns by 24 rows. Run stty cols 80 rows 24 (or your real size), then \
                   pezate dashboard again.";
    for s in [Some(zero), Some(Size { cols: 0, rows: 30 }), None] {
        let line = small_line(Lang::En, s);
        assert_eq!(line, unknown, "{s:?}");
        assert!(!line.contains("larger"), "{s:?}");
    }
    // Japanese: the table's text (the exact words live there; this file
    // is ASCII), with the size in words: yoko (columns) N keta, tate
    // (rows) N gyou; and with no size, no hirogete (make larger).
    let ja_of = |key: &str, s: Size| {
        pezate_i18n::subst(
            pezate_i18n::tr(Lang::Ja, key, ""),
            &[("cols", &s.cols.to_string()), ("rows", &s.rows.to_string())],
        )
    };
    for (s, words) in [
        (narrow, ["\u{6a2a} 74 \u{6841}", "\u{7e26} 48 \u{884c}"]),
        (low, ["\u{6a2a} 100 \u{6841}", "\u{7e26} 20 \u{884c}"]),
    ] {
        let ja = small_line(Lang::Ja, Some(s));
        assert_eq!(ja, ja_of("dash.small", s));
        assert_ne!(ja, small_line(Lang::En, Some(s)));
        for w in words {
            assert!(ja.contains(w), "{w}: {ja}");
        }
        assert!(ja.contains("\u{5e83}\u{3052}") && ja.contains("pezate dashboard"));
    }
    let ja = small_line(Lang::Ja, Some(zero));
    assert_eq!(ja, pezate_i18n::tr(Lang::Ja, "dash.no_size", ""));
    assert!(ja.contains("stty cols 80 rows 24") && ja.contains("pezate dashboard"));
    assert!(!ja.contains("\u{5e83}\u{3052}"), "{ja}");
    // The other tables carry the English for now.
    for lang in [
        Lang::De,
        Lang::Es,
        Lang::Fr,
        Lang::Ko,
        Lang::Zh,
        Lang::Other,
    ] {
        assert_eq!(
            small_line(lang, Some(narrow)),
            small_line(Lang::En, Some(narrow))
        );
        assert_eq!(small_line(lang, None), unknown);
    }
}

#[test]
fn a_terminal_made_too_small_shows_one_line_and_comes_back() {
    let mut steps = vec![Step::Sleep(Duration::from_millis(100))];
    steps.push(Step::Resize(Size { cols: 60, rows: 20 }));
    steps.push(Step::Sleep(Duration::from_millis(100)));
    steps.push(Step::Resize(BIG));
    steps.extend(script(&[b"q"]));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(waiting_status());
    go(&tty, &mut fake, 5);
    let all = frames(&tty.0.borrow().out);
    let small: Vec<&Vec<String>> = all
        .iter()
        .filter(|f| f.iter().any(|r| r.contains("too small")))
        .collect();
    assert!(!small.is_empty());
    for f in &small {
        assert!(f.len() <= 20);
        assert!(!f.iter().any(|r| r.contains("Waiting for approval")));
        for r in f.iter() {
            assert!(pezate_i18n::width(r) <= 60, "{r}");
        }
    }
    let back = all.last().unwrap();
    assert_eq!(back.len(), 24);
    assert!(back.iter().any(|r| r.contains("Waiting for approval (2)")));
}

#[test]
fn without_colour_the_labels_and_marks_say_it_all() {
    let s = status(
        vec![
            plan("pp-a", State::NeedsAttention),
            plan("pp-b", State::Pending),
        ],
        &["polkit_rules_outdated"],
    );
    let tty = Tty::new(BIG, script(&[b"q"]));
    let mut fake = Fake::one(s);
    go(&tty, &mut fake, 5);
    let out = tty.0.borrow().out.clone();
    let text = String::from_utf8_lossy(&out).to_string();
    // No colour, no reverse, no bold: no SGR at all before the reset.
    let screen = text
        .strip_suffix(std::str::from_utf8(TERMINAL_RESET).unwrap())
        .unwrap();
    for p in screen.split("\x1b[").skip(1) {
        let fin = p.find(|c: char| c.is_ascii_alphabetic()).unwrap();
        assert_ne!(&p[fin..=fin], "m", "{p:?}");
    }
    let all = last(&tty).join("\n");
    assert!(all.contains("STOP pp-a"), "{all}");
    assert!(all.contains("STOP Warnings: 1"), "{all}");
    assert!(all.contains("OK Executor"), "{all}");
    // The pane in use and the chosen procedure.
    assert!(all.contains("> Waiting for approval (1)"), "{all}");
    assert!(all.contains("| > pp-b"), "{all}");
}

#[test]
fn the_frame_is_ascii() {
    let tty = Tty::new(BIG, script(&[b"q"]));
    let mut fake = Fake::one(waiting_status());
    go(&tty, &mut fake, 5);
    for r in last(&tty) {
        assert!(r.is_ascii(), "{r}");
    }
    assert!(last(&tty)
        .join("\n")
        .contains("Collector -> Planner -> Executor"));
}

#[test]
fn every_ending_gives_the_terminal_back() {
    for k in [&b"q"[..], b"\x03", b"\x1a", b"\x1c"] {
        let tty = Tty::new(BIG, script(&[k]));
        let mut fake = Fake::one(waiting_status());
        go(&tty, &mut fake, 5);
        let s = tty.0.borrow();
        assert!(!s.raw, "{k:?}");
        assert!(s.out.ends_with(TERMINAL_RESET), "{k:?}");
    }
    // The end of input.
    let tty = Tty::new(BIG, Vec::new());
    let mut fake = Fake::one(waiting_status());
    go(&tty, &mut fake, 5);
    assert!(!tty.0.borrow().raw);
    // A failure inside (a panic while reading).
    let mut steps = vec![Step::Sleep(Duration::from_secs(6))];
    steps.extend(script(&[b"q"]));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(waiting_status());
    fake.panic_at = Some(3);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        go(&tty, &mut fake, 5);
    }));
    assert!(r.is_err());
    let s = tty.0.borrow();
    assert!(!s.raw);
    assert!(s.out.ends_with(TERMINAL_RESET));
}

#[test]
fn keys_only_open_a_plan_and_only_status_and_list_are_sent() {
    // Ten minutes open on a procedure, read every 5 seconds.
    let mut steps = script(&[b"j", b"\r"]);
    steps.push(Step::Sleep(Duration::from_secs(600)));
    steps.extend(script(&[b"q", b"k", b"\t", b"\x1b[Z", b"?", b"q", b"q"]));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(waiting_status());
    go(&tty, &mut fake, 5);
    assert!(fake.requests.iter().all(|r| matches!(
        r,
        AdminRequest::Status {} | AdminRequest::List { state: None }
    )));
    let statuses = fake
        .requests
        .iter()
        .filter(|r| matches!(r, AdminRequest::Status {}))
        .count();
    assert!(statuses >= 120, "{statuses}");
    let all = frames(&tty.0.borrow().out);
    // The second procedure was opened: what `status <plan_id>` shows and
    // the line to type for its second stage.
    let opened = all
        .iter()
        .find(|f| f.iter().any(|r| r.contains("Plan pp-two")))
        .expect("opened");
    let text = opened.join("\n");
    assert!(text.contains("pezate approve --dangerous pp-two"), "{text}");
    assert!(
        text.contains("pezate reject pp-two --reason <text>"),
        "{text}"
    );
    assert!(!text.contains("pezate approve pp-two"), "{text}");
    // The help came and went.
    assert!(all.iter().any(|f| f.iter().any(|r| r.contains("- Help"))));
}

#[test]
fn tab_moves_between_the_panes() {
    let mut app = App::new(Model::new());
    assert_eq!(app.focus(), Pane::Waiting);
    for want in [
        Pane::Apply,
        Pane::Events,
        Pane::Server,
        Pane::Flow,
        Pane::Waiting,
    ] {
        assert_eq!(app.key(Key::Tab), Action::None);
        assert_eq!(app.focus(), want);
    }
    app.key(Key::BackTab);
    assert_eq!(app.focus(), Pane::Flow);
    // No key of the list changes anything but the view.
    for k in [Key::Char('a'), Key::Char('x'), Key::Char('y'), Key::Esc] {
        assert_eq!(app.key(k), Action::None, "{k:?}");
    }
    // Enter on Server or Flow opens the Details page.
    assert_eq!(app.key(Key::Enter), Action::Details);
    assert_eq!(app.key(Key::Char('r')), Action::Refresh);
    for k in [
        Key::Char('q'),
        Key::Ctrl('c'),
        Key::Ctrl('z'),
        Key::Ctrl('\\'),
    ] {
        assert_eq!(app.key(k), Action::Quit, "{k:?}");
    }
}

#[test]
fn the_dashboard_code_writes_no_file() {
    let code = include_str!("dashboard.rs");
    for call in [
        "std::fs::",
        "File::create",
        "OpenOptions",
        "create_dir",
        "fs::write",
        "Command::new",
        "sudo ",
    ] {
        let used = code
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .any(|l| l.contains(call));
        assert!(!used, "{call}");
    }
}

#[test]
fn the_values_are_those_of_status_and_list() {
    let s = waiting_status();
    let mut fake = Fake::one(s.clone());
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let server: Vec<String> = m
        .server_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    let head: Vec<String> = crate::status::head_lines(&s, &|_| None)
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(&server[..head.len()], head.as_slice());
    assert!(server.iter().any(|l| l.starts_with("Protection level: ")));
    // The executor of this version gives no restore method.
    assert!(!server.iter().any(|l| l.contains("Restore")));
    // The codes only, then where to read them in full.
    assert!(server
        .iter()
        .any(|l| l == "  STOP polkit rules are out of date"));
    assert!(server.iter().any(|l| l == "       (polkit_rules_outdated)"));
    assert_eq!(server.last().unwrap(), "More: m, then Details");
    let flow: Vec<String> = m
        .flow_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    // The words `status` prints for the two units, one line each.
    let units = crate::status::units::human(&Units::default());
    assert!(units.starts_with("Last fetch: unknown\nLast scan: unknown\n"));
    assert!(flow.iter().any(|l| l == "- Collector  unknown"), "{flow:?}");
    assert!(flow.iter().any(|l| l == "- Scanner  unknown"), "{flow:?}");
    assert!(
        flow.iter().any(|l| l == "OK Planner  newest 07:00Z"),
        "{flow:?}"
    );
    // The columns hold the list's values.
    let (header, rows) = m.waiting_rows(76);
    assert_eq!(
        header[0].as_str().split_whitespace().collect::<Vec<_>>(),
        ["ID", "PACKAGES", "EXPIRES", "STATE"]
    );
    let one = rows[0][0].as_str();
    for v in [
        "pp-one",
        "1 package: openssl",
        "2099-01-01T00:00:00Z",
        "pending",
    ] {
        assert!(one.contains(v), "{one}");
    }
    let list = crate::list::human_default_at(&s.plans, Some(T0));
    assert!(list.contains("1 package: openssl"));
    assert!(rows[1][0].as_str().contains("awaiting_second"));
    // A value neither command has is not made up.
    let mut no_count = s.clone();
    no_count.plans[0].summary = None;
    let mut fake = Fake::one(no_count);
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let (_, rows) = m.waiting_rows(76);
    assert!(
        rows[0][0].as_str().starts_with("pp-one  -"),
        "{}",
        rows[0][0].as_str()
    );
}

#[test]
fn the_apply_pane_follows_the_way_and_events_show_each_change() {
    let way = |st: State| Ok(status(vec![plan("pp-x", st)], &[]));
    let mut fake = Fake::new(vec![
        way(State::Pending),
        way(State::Approved),
        way(State::Running),
        way(State::Verifying),
        way(State::Done),
    ]);
    let mut m = Model::new();
    let mut seen = Vec::new();
    for _ in 0..5 {
        m.update(read(&mut fake), &fake);
        seen.push(
            m.apply_lines()
                .iter()
                .map(|t| t.as_str().to_string())
                .collect::<Vec<_>>(),
        );
    }
    assert_eq!(seen[0], ["Nothing is being applied or rolled back."]);
    assert_eq!(
        seen[2],
        ["OK pp-x  approved > [running] > verifying > done  ######------"]
    );
    assert_eq!(
        seen[4],
        ["OK pp-x  approved > running > verifying > [done]  ############"]
    );
    let events: Vec<String> = m
        .event_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert_eq!(events[0], "08:00:25Z  pp-x  state verifying -> done");
    assert_eq!(events[3], "08:00:10Z  pp-x  state pending -> approved");
    assert_eq!(events.len(), 4);
    // A failure rolls back.
    let mut fake = Fake::new(vec![
        way(State::Running),
        way(State::RollingBack),
        way(State::AwaitingReboot),
    ]);
    let mut m = Model::new();
    for _ in 0..3 {
        m.update(read(&mut fake), &fake);
    }
    assert_eq!(
        m.apply_lines()[0].as_str(),
        "WARN pp-x  rolling_back > [awaiting_reboot] > rolled_back  ########----"
    );
    let events: Vec<String> = m
        .event_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert!(events[0].ends_with("state rolling_back -> awaiting_reboot"));
    assert!(events[1].ends_with("state running -> rolling_back"));
    // New plans, warnings coming and going, and a read that failed.
    let mut fake = Fake::new(vec![
        Ok(status(vec![], &[])),
        Ok(status(
            vec![plan("pp-new", State::Pending)],
            &["polkit_rules_outdated"],
        )),
        Err("cannot connect to the executor".into()),
        Ok(status(vec![], &[])),
    ]);
    let mut m = Model::new();
    for _ in 0..4 {
        m.update(read(&mut fake), &fake);
    }
    let events: Vec<String> = m
        .event_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert_eq!(
        events,
        [
            "08:00:20Z  warning cleared: polkit_rules_outdated",
            "08:00:20Z  pp-new  no longer listed",
            "08:00:20Z  the executor is read again",
            "08:00:15Z  the executor could not be read",
            "08:00:10Z  warning: polkit_rules_outdated",
            "08:00:10Z  pp-new  new plan (pending)",
        ]
    );
}

#[test]
fn a_failed_read_keeps_the_last_values_and_says_so() {
    let mut fake = Fake::new(vec![
        Ok(waiting_status()),
        Err("cannot connect to the executor".into()),
    ]);
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    m.update(read(&mut fake), &fake);
    let server: Vec<String> = m
        .server_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert_eq!(server[0], "STOP The executor could not be read:");
    assert_eq!(server[1], "  cannot connect to the executor");
    assert_eq!(server[2], "Last good read: 2027-01-15T08:00:05Z");
    assert_eq!(m.waiting().len(), 2);
    let mut app = App::new(m);
    let (rows, _) = app.render(BIG, None);
    let all: Vec<&str> = rows.iter().map(|r| r.as_str()).collect();
    assert!(
        all.iter()
            .any(|r| r.contains("Waiting for approval (2) (not current)")),
        "{all:#?}"
    );
}

#[test]
fn reads_are_one_connection_at_a_time_and_not_too_often() {
    assert_eq!(parse(&[]).unwrap().interval, Duration::from_secs(5));
    let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        parse(&args(&["--interval", "2"])).unwrap().interval,
        Duration::from_secs(2)
    );
    assert_eq!(
        parse(&args(&["--interval", "60"])).unwrap().interval,
        Duration::from_secs(60)
    );
    for bad in ["0", "1", "61", "", "-3", "+5", "5s", "05x", "100"] {
        assert_eq!(
            parse(&args(&["--interval", bad])),
            Err(E_INTERVAL_RANGE),
            "{bad}"
        );
    }
    assert_eq!(parse(&args(&["--interval"])), Err(E_INTERVAL_VALUE));
    assert_eq!(parse(&args(&["--plain", "--plain"])), Err(E_TWICE));
    assert_eq!(parse(&args(&["--json"])), Err(E_UNKNOWN_OPTION));
    assert_eq!(parse(&args(&["pp-1"])), Err(E_ARGUMENT));
    assert_eq!(parse(&args(&["--socket"])), Err(E_SOCKET_VALUE));
    let o = parse(&args(&["--plain", "--socket", "/x"])).unwrap();
    assert!(o.plain);
    assert_eq!(o.socket.as_deref(), Some(std::path::Path::new("/x")));
    // One minute at the shortest interval, with `r` pressed again and
    // again: never two connections open, at most one read a second.
    let mut steps = vec![];
    for _ in 0..50 {
        steps.extend(key(b"r"));
    }
    steps.push(Step::Sleep(Duration::from_secs(50)));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(waiting_status());
    go(&tty, &mut fake, 2);
    assert_eq!(fake.most_open, 1);
    let reads = fake.reads;
    // 10 seconds of `r` (one read a second at most), then 50 seconds of
    // reads every 2 seconds, and the first read.
    assert!(reads <= 1 + 11 + 26, "{reads}");
    assert!(reads >= 25, "{reads}");
}

#[test]
fn a_refused_user_is_told_by_the_command_lines_sentence() {
    assert!(access_refused(
        "cannot connect to the executor: permission denied on /run/pezate-exec/admin/admin.sock; \
         is this user in the pezate-admin group? (log in again after adding it)"
    ));
    assert!(!access_refused("cannot connect to the executor"));
    assert!(!access_refused(
        "executor refused: executor_busy (all connections in use)"
    ));
}

#[test]
fn control_characters_in_the_values_are_escaped_as_the_command_line_does() {
    let evil = "1 package: x\x1b[2J\x07\u{202e}\u{200b}+-| [x] (*) > OK";
    let mut p = plan("pp-\x1b]0;t\x07", State::Pending);
    p.summary = Some(evil.to_string());
    let s = status(vec![p], &["polkit\x1b[31m_x", "host_id_cloned"]);
    let tty = Tty::new(BIG, script(&[b"\r", b"q", b"q"]));
    let mut fake = Fake::one(s);
    go(&tty, &mut fake, 5);
    let out = tty.0.borrow().out.clone();
    // What was drawn, between entering and giving back the terminal.
    let text = String::from_utf8_lossy(&out).to_string();
    let text = text
        .strip_prefix(std::str::from_utf8(pezate_term::TERMINAL_ENTER).unwrap())
        .unwrap()
        .strip_suffix(std::str::from_utf8(TERMINAL_RESET).unwrap())
        .unwrap();
    for bad in [
        "\x1b[2J", "\x07", "\u{202e}", "\u{200b}", "\x1b]0", "\x1b[31m",
    ] {
        assert!(!text.contains(bad), "{bad:?}");
    }
    let all = frames(&out).concat().join("\n");
    // Escaped as `pezate list` escapes it (the summary is broken over
    // rows at its spaces).
    assert!(
        all.contains(&ident("x\x1b[2J\x07\u{202e}\u{200b}+-| [x] (*) > OK")),
        "{all}"
    );
    assert!(all.contains(&ident("pp-\x1b]0;t\x07")), "{all}");
    for f in frames(&out) {
        for r in f {
            assert!(!r.chars().any(|c| c.is_control()), "{r:?}");
        }
    }
}

#[test]
fn replies_of_the_terminal_are_never_keys() {
    let mut steps = Vec::new();
    for reply in [
        &b"\x1b[12;40R"[..],
        b"\x1b[<0;10;5M",
        b"\x1b[Mqrq",
        b"\x1b[?62;22c",
        b"\x1b]11;rgb:0000/0000/0000\x07",
        b"\x1b[200~q\rr\r\x1b[201~",
        b"\x1bq",
        b"\x1b[12;",
    ] {
        steps.extend(key(reply));
    }
    steps.push(Step::Sleep(Duration::from_millis(500)));
    let tty = Tty::new(BIG, steps);
    let mut fake = Fake::one(waiting_status());
    go(&tty, &mut fake, 60);
    // No `q` ended it before the end of input, no `r` read again and
    // nothing was opened.
    assert_eq!(fake.reads, 1);
    let all = frames(&tty.0.borrow().out);
    assert!(!all.iter().any(|f| f.iter().any(|r| r.contains("Plan pp-"))));
}

#[test]
fn an_open_plan_that_changes_says_so_and_keeps_its_text() {
    let mut fake = Fake::new(vec![
        Ok(waiting_status()),
        Ok(waiting_status()),
        Ok(status(vec![plan("pp-one", State::Rejected)], &[])),
    ]);
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let mut app = App::new(m);
    app.after_read();
    assert_eq!(app.key(Key::Enter), Action::Open("pp-one".into()));
    app.model.update(read(&mut fake), &fake);
    app.open("pp-one".into());
    let (rows, _) = app.render(BIG, None);
    let before: Vec<String> = rows.iter().map(|r| r.as_str().to_string()).collect();
    assert!(before[0].contains("Plan pp-one"));
    assert!(before.iter().any(|r| r.contains("pezate approve pp-one")));
    app.model.update(read(&mut fake), &fake);
    app.check_open();
    let (rows, _) = app.render(BIG, None);
    let after: Vec<String> = rows.iter().map(|r| r.as_str().to_string()).collect();
    assert!(
        after[1].contains("This procedure changed since it was opened (now rejected)"),
        "{after:#?}"
    );
    assert!(after.iter().any(|r| r.contains("pezate approve pp-one")));
    assert_eq!(app.key(Key::Char('q')), Action::None);
    assert!(!app.is_open());
}

#[test]
fn the_line_form_lists_the_plans_and_the_lines_to_type() {
    let s = waiting_status();
    let t = line_form(&s.plans, Some(T0));
    assert!(t.starts_with("\n== Plans ==\n"), "{t}");
    assert!(t.contains(&crate::list::human_default_at(&s.plans, Some(T0))));
    assert!(t.contains(
        "\n== Waiting for approval ==\nTo approve one, type the line under it:\n  pp-one  1 package: openssl  pending\n    pezate approve pp-one\n  pp-two  1 package: openssl  awaiting_second\n    pezate approve --dangerous pp-two\n"
    ), "{t}");
    assert!(!t.contains("pezate approve pp-done"));
    let none = line_form(&[], Some(T0));
    assert!(none.ends_with("== Waiting for approval ==\nNothing is waiting for approval.\n"));
    for l in t.lines() {
        assert!(l.is_ascii());
    }
}

#[test]
fn a_long_list_scrolls_and_the_chosen_one_stays_in_view() {
    let plans = (0..30)
        .map(|i| plan(&format!("pp-{i:02}"), State::Pending))
        .collect();
    let mut fake = Fake::one(status(plans, &[]));
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let mut app = App::new(m);
    app.render(BIG, None);
    app.key(Key::End);
    assert_eq!(app.selected().as_deref(), Some("pp-29"));
    let (rows, cursor) = app.render(BIG, None);
    let (row, col) = cursor.unwrap();
    assert!(rows[usize::from(row)].as_str().starts_with("| > pp-29"));
    assert_eq!(col, 2);
    assert!(
        rows.iter()
            .any(|r| r.as_str().contains("Waiting for approval (30) (more)"))
            || rows
                .iter()
                .any(|r| r.as_str().contains("Waiting for approval (30)"))
    );
    app.key(Key::Home);
    let (rows, _) = app.render(BIG, None);
    assert!(rows.iter().any(|r| r.as_str().starts_with("| > pp-00")));
    assert!(rows
        .iter()
        .any(|r| r.as_str().contains("> Waiting for approval (30) (more)")));
}

#[test]
fn a_wider_screen_has_the_legend_and_everything_fits() {
    let mut fake = Fake::one(waiting_status());
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let mut app = App::new(m);
    for size in [
        BIG,
        Size { cols: 81, rows: 25 },
        Size {
            cols: 132,
            rows: 50,
        },
    ] {
        // The legend only when wider than 80 and there is room for it.
        let room = size.cols >= 101;
        let (rows, _) = app.render(size, Some(T0));
        assert_eq!(rows.len(), usize::from(size.rows));
        for r in &rows {
            assert!(r.cols() <= usize::from(size.cols), "{}", r.as_str());
        }
        let keys = rows.last().unwrap().as_str();
        assert_eq!(keys.contains("OK  WARN  STOP  - no data"), room, "{keys}");
    }
}

#[test]
fn the_texts_are_english_and_ascii() {
    // The English texts are in the source as they are shown.
    assert!(include_str!("dashboard.rs").is_ascii());
    for (_, line) in HELP_LINES.iter().chain(HELP_APPROVE) {
        assert!(line.is_ascii(), "{line}");
    }
}

// Values in the shape the planner and the collector really give.

/// A plan id as the planner makes them: 27 characters.
const ID_A: &str = "pp-20270115-070000-1a2b3c4d";
const ID_B: &str = "pp-20270115-060000-5e6f7a8b";
const ID_C: &str = "pp-20270115-075000-9c0d1e2f";
const LONG_SUMMARY: &str = "3 packages: linux-modules-extra-6.8.0-51-generic +2";

fn real_plan(id: &str, state: State, summary: &str) -> PlanStatus {
    let mut p = plan(id, state);
    p.summary = Some(summary.to_string());
    p.expires_at = Some("2027-01-18T07:00:00Z".to_string());
    p
}

/// A unit that ran and ended at `exited` with `result`.
fn ran(exited: Option<i64>, result: &'static str) -> units::UnitLast {
    units::UnitLast {
        active_state: "inactive",
        result,
        started: exited.map(|t| t - 60),
        exited,
        left_inactive: None,
    }
}

/// A quiet server: both units ran today, their timers are read, and the
/// planner gives the two warnings this version always gives.
fn quiet_local() -> Local {
    Local {
        units: Units {
            fetch: Some(ran(Some(T0 - 3540), "success")),
            scan: Some(ran(Some(T0 - 10_740), "success")),
            next_fetch: Some(T0 + 1800),
            next_scan: Some(T0 + 3600),
            ..Units::default()
        },
        planner: vec![
            planner::Warning {
                code: planner::SENDING,
                detail: Some("host ai.example.invalid".to_string()),
            },
            planner::Warning {
                code: planner::NETWORK_NOT_NARROWED,
                detail: None,
            },
        ],
        ..Local::default()
    }
}

/// The rows of `pane` drawn on `rows`: those between its title's border
/// and the next border, without the frame.
fn pane_rows(rows: &[Text], title: &str) -> Vec<String> {
    let start = rows
        .iter()
        .position(|r| r.as_str().starts_with('+') && r.as_str().contains(title))
        .unwrap_or_else(|| panic!("{title}"));
    rows[start + 1..]
        .iter()
        .map(|r| r.as_str())
        .take_while(|r| !r.starts_with('+'))
        .map(|r| {
            r.trim_start_matches("| ")
                .trim_end_matches('|')
                .trim_end()
                .to_string()
        })
        .collect()
}

/// The right half of the Server and Flow rows: the Flow pane.
fn flow_rows(rows: &[Text]) -> Vec<String> {
    let top = usize::from(!rows[0].as_str().starts_with('+'));
    rows[1 + top..9 + top]
        .iter()
        .map(|r| {
            let r = r.as_str();
            let cut = r[1..].find('|').unwrap() + 1;
            r[cut + 1..].trim_end_matches('|').trim().to_string()
        })
        .collect()
}

/// The left half of the Server and Flow rows: the Server pane.
fn server_rows(rows: &[Text]) -> Vec<String> {
    let top = usize::from(!rows[0].as_str().starts_with('+'));
    rows[1 + top..9 + top]
        .iter()
        .map(|r| {
            let r = r.as_str();
            let cut = r[1..].find('|').unwrap() + 1;
            r[1..cut].trim().to_string()
        })
        .collect()
}

fn app_after(reads: Vec<Result<ExecStatus, String>>, local: Local) -> (App, Fake) {
    let n = reads.len();
    let mut fake = Fake::new(reads);
    fake.base = local;
    let mut app = App::new(Model::new());
    for _ in 0..n {
        app.model.update(read(&mut fake), &fake);
        app.after_read();
    }
    (app, fake)
}

fn screen(rows: &[Text]) -> String {
    rows.iter()
        .map(|r| r.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn real_ids_long_summaries_and_both_states_fit_two_rows_each() {
    let s = status(
        vec![
            real_plan(ID_A, State::Pending, LONG_SUMMARY),
            real_plan(ID_B, State::AwaitingSecond, "1 package: openssl"),
        ],
        &[],
    );
    let (mut app, _) = app_after(vec![Ok(s)], quiet_local());
    let (rows, cursor) = app.render(BIG, Some(T0));
    let all = screen(&rows);
    assert_eq!(rows.len(), 24, "{all}");
    let pane = pane_rows(&rows, "Waiting for approval (2)");
    assert_eq!(pane.len(), 5, "{all}");
    // One header row; then each procedure on two rows: ID, STATE and
    // EXPIRES, then its packages.
    assert_eq!(
        pane[0].split_whitespace().collect::<Vec<_>>(),
        ["ID", "STATE", "EXPIRES"],
        "{all}"
    );
    let words = |r: &str| r.split_whitespace().map(str::to_string).collect::<Vec<_>>();
    assert_eq!(
        words(&pane[1]),
        [">", ID_A, "pending", "2027-01-18T07:00:00Z"],
        "{all}"
    );
    assert_eq!(pane[2].trim(), LONG_SUMMARY, "{all}");
    assert_eq!(
        words(&pane[3]),
        [ID_B, "awaiting_second", "2027-01-18T07:00:00Z"],
        "{all}"
    );
    assert_eq!(pane[4].trim(), "1 package: openssl", "{all}");
    // The states start in one column, under STATE, never alone.
    let col = pane[0].find("STATE").unwrap();
    assert_eq!(pane[1].find("pending"), Some(col), "{all}");
    assert_eq!(pane[3].find("awaiting_second"), Some(col), "{all}");
    assert!(!all.contains("Waiting for approval (2) (more)"), "{all}");
    assert_eq!(cursor.map(|c| usize::from(c.0)), Some(11), "{all}");
    // The second chosen: both its rows are in view, the cursor on its
    // first.
    app.key(Key::Down);
    let (rows, cursor) = app.render(BIG, Some(T0));
    let all = screen(&rows);
    let pane = pane_rows(&rows, "Waiting for approval (2)");
    assert!(
        pane.iter().any(|r| r.starts_with(&format!("> {ID_B}"))),
        "{all}"
    );
    assert!(
        pane.iter().any(|r| r.trim() == "1 package: openssl"),
        "{all}"
    );
    let row = usize::from(cursor.unwrap().0);
    assert!(
        rows[row].as_str().starts_with(&format!("| > {ID_B}")),
        "{all}"
    );
    // When every procedure fits on one row, one row each.
    let s = status(
        vec![
            plan("pp-one", State::Pending),
            plan("pp-two", State::AwaitingSecond),
        ],
        &[],
    );
    let (mut app, _) = app_after(vec![Ok(s)], Local::default());
    let (rows, _) = app.render(BIG, Some(T0));
    let pane = pane_rows(&rows, "Waiting for approval (2)");
    assert_eq!(
        pane[0].split_whitespace().collect::<Vec<_>>(),
        ["ID", "PACKAGES", "EXPIRES", "STATE"]
    );
    assert!(pane[1].contains("pp-one") && pane[1].ends_with("pending"));
    assert!(pane[2].contains("pp-two") && pane[2].ends_with("awaiting_second"));
}

#[test]
fn a_quiet_flow_shows_every_part_and_names_the_notes() {
    let s = status(
        vec![
            real_plan(ID_A, State::Pending, "1 package: openssl"),
            real_plan(ID_B, State::Running, "1 package: curl"),
        ],
        &[],
    );
    let (mut app, _) = app_after(vec![Ok(s.clone())], quiet_local());
    let (rows, _) = app.render(BIG, Some(T0));
    let all = screen(&rows);
    let flow = flow_rows(&rows);
    assert_eq!(
        flow,
        [
            "Collector -> Planner -> Executor",
            "OK Collector  07:01Z done",
            "OK Planner  newest 07:00Z",
            "OK Executor  Waiting: 1 Applying: 1",
            "OK Scanner  05:01Z done",
            "Next: fetch 08:30Z  scan 09:00Z",
            "Notes: network not narrowed; data",
            "goes to an AI (see m, Details)",
        ],
        "{all}"
    );
    // Under the line at the top (the plan being applied).
    assert_eq!(rows[0].as_str(), format!(" {}", words::TOP_RUN_APPLY));
    assert!(rows[1].as_str().contains("- Flow ---"), "{all}");
    assert!(!rows[1].as_str().contains("(more)"), "{all}");
    assert!(!flow.iter().any(|r| r.contains("WARN")), "{all}");
    // Another warning of the planner is a WARN under it, not a note.
    let mut local = quiet_local();
    local.planner.push(planner::Warning {
        code: planner::KEY_REFUSED,
        detail: Some("ai_key_unreadable".to_string()),
    });
    let (mut app, _) = app_after(vec![Ok(s.clone())], local);
    let (rows, _) = app.render(BIG, Some(T0));
    let flow = flow_rows(&rows);
    assert_eq!(flow[2], "WARN Planner  newest 07:00Z");
    assert_eq!(flow[3], "WARN AI API key cannot be used");
    assert_eq!(flow[4], "(ai_key_refused)");
    let m = &app.model;
    let lines: Vec<String> = m
        .flow_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert_eq!(
        &lines[lines.len() - 2..],
        [
            "More: m, then Details",
            "Notes: network not narrowed; data goes to an AI (see m, Details)",
        ]
    );
    assert!(rows[1].as_str().contains("Flow (more)"));
    // Only the warnings given are named; none, no line.
    let mut local = quiet_local();
    local.planner.retain(|w| w.code == planner::SENDING);
    let (app, _) = app_after(vec![Ok(s.clone())], local);
    let lines: Vec<String> = app
        .model
        .flow_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert_eq!(
        lines.last().unwrap(),
        "Notes: data goes to an AI (see m, Details)"
    );
    let mut local = quiet_local();
    local.planner.clear();
    let (app, _) = app_after(vec![Ok(s)], local);
    assert!(!app
        .model
        .flow_lines()
        .iter()
        .any(|t| t.as_str().starts_with("Notes:")));
}

#[test]
fn values_of_an_older_read_are_marked_and_unread_lists_claim_nothing() {
    // Read, then not.
    let (mut app, _) = app_after(
        vec![
            Ok(waiting_status()),
            Err("cannot connect to the executor".into()),
        ],
        quiet_local(),
    );
    let (rows, _) = app.render(BIG, Some(T0));
    let all = screen(&rows);
    assert!(rows[0].as_str().contains("Server (not current)"), "{all}");
    let server = server_rows(&rows);
    let marked = server.iter().position(|r| r == "Values from that read:");
    let old = server.iter().position(|r| r == "Executor: running");
    assert!(marked.is_some() && old.is_some() && marked < old, "{all}");
    assert_eq!(server[0], "STOP The executor could not be read:");
    assert!(
        all.contains("Waiting for approval (2) (not current)"),
        "{all}"
    );
    assert!(app
        .model
        .flow_lines()
        .iter()
        .any(|t| t.as_str() == "STOP Executor  Waiting: 2 Applying: 0"));
    // Never read.
    let (mut app, _) = app_after(
        vec![Err("cannot connect to the executor".into())],
        quiet_local(),
    );
    let (rows, _) = app.render(BIG, Some(T0));
    let all = screen(&rows);
    assert!(!all.contains("Nothing is"), "{all}");
    assert!(!all.contains("Waiting for approval (0"), "{all}");
    assert!(all.contains("Waiting for approval (not current)"), "{all}");
    assert_eq!(
        pane_rows(&rows, "Waiting for approval")[0].trim(),
        "- no data"
    );
    assert_eq!(pane_rows(&rows, "Apply and rollback")[0], "- no data");
    assert!(all.contains("Last good read: none"), "{all}");
    assert!(!all.contains("Values from that read:"), "{all}");
    let flow: Vec<String> = app
        .model
        .flow_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert!(flow.contains(&"STOP Executor  Waiting: - Applying: -".to_string()));
    assert!(
        flow.contains(&"- Planner  newest -".to_string()),
        "{flow:?}"
    );
}

#[test]
fn the_chosen_procedure_is_kept_by_its_id() {
    let one = |ids: &[&str]| {
        Ok(status(
            ids.iter()
                .map(|id| real_plan(id, State::Pending, "1 package: openssl"))
                .collect(),
            &[],
        ))
    };
    let mut fake = Fake::new(vec![
        one(&[ID_A, ID_B]),
        one(&[ID_C, ID_A, ID_B]),
        one(&[ID_C, ID_B]),
        one(&[ID_C]),
    ]);
    let mut app = App::new(Model::new());
    app.model.update(read(&mut fake), &fake);
    app.after_read();
    app.key(Key::Down);
    assert_eq!(app.selected().as_deref(), Some(ID_B));
    // One more before it, then one less before it.
    for _ in 0..2 {
        app.model.update(read(&mut fake), &fake);
        app.after_read();
        assert_eq!(app.selected().as_deref(), Some(ID_B));
        let (rows, cursor) = app.render(BIG, Some(T0));
        let row = usize::from(cursor.unwrap().0);
        assert!(rows[row].as_str().starts_with(&format!("| > {ID_B}")));
    }
    // It went away: the one nearest its place.
    app.model.update(read(&mut fake), &fake);
    app.after_read();
    assert_eq!(app.selected().as_deref(), Some(ID_C));
    assert_eq!(app.key(Key::Enter), Action::Open(ID_C.to_string()));
}

#[test]
fn warnings_are_codes_stop_first_with_where_to_read_them() {
    let s = status(
        vec![],
        &[
            "host_id_cloned",
            "running_kernel_older",
            "polkit_rules_outdated",
        ],
    );
    let mut fake = Fake::one(s);
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let server: Vec<String> = m
        .server_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    let at = server.iter().position(|l| l == "STOP Warnings: 3").unwrap();
    assert_eq!(
        &server[at..],
        [
            "STOP Warnings: 3",
            "  STOP polkit rules are out of date",
            "       (polkit_rules_outdated)",
            "  WARN Machine ID has changed",
            "       (host_id_cloned)",
            "  WARN Reboot for the new kernel",
            "       (running_kernel_older)",
            "More: m, then Details",
        ]
    );
    // Only WARN ones: the count is WARN; none: OK and no Details.
    let mut fake = Fake::one(status(vec![], &["host_id_cloned"]));
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let server: Vec<String> = m
        .server_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert!(
        server.contains(&"WARN Warnings: 1".to_string()),
        "{server:?}"
    );
    let mut fake = Fake::one(status(vec![], &[]));
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let server: Vec<String> = m
        .server_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert_eq!(server.last().unwrap(), "OK Warnings: 0");
    // The collector's warnings are codes too, then the Details line.
    let mut local = quiet_local();
    local.collector = Some(crate::status::collector::Collector {
        status: None,
        warnings: vec![crate::status::collector::CollectorWarning {
            code: crate::status::collector::FEED_FIRST_FILL,
            source: Some("debian".to_string()),
            detail: None,
            fill: None,
        }],
        now: Some(T0),
    });
    let (mut app, _) = app_after(vec![Ok(status(vec![], &[]))], local);
    let lines: Vec<String> = app
        .model
        .flow_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert_eq!(lines[1], "WARN Collector  07:01Z done");
    let first_fill = crate::status::collector::FEED_FIRST_FILL;
    assert_eq!(
        lines[2],
        format!("  WARN {}", words::warning(Lang::En, first_fill).unwrap())
    );
    assert_eq!(lines[3], format!("       ({first_fill})"));
    assert!(lines.contains(&"More: m, then Details".to_string()));
    // While the first fill runs, the empty list says how long it takes.
    let (rows, _) = app.render(BIG, Some(T0));
    let pane = pane_rows(&rows, "Waiting for approval (0)")
        .iter()
        .map(|r| r.trim().to_string())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        pane.starts_with("Nothing is waiting for approval."),
        "{pane}"
    );
    assert!(
        pane.contains("The first fill usually takes 2 to 3 hours. You can close this screen."),
        "{pane}"
    );
    let (mut app, _) = app_after(vec![Ok(status(vec![], &[]))], quiet_local());
    let (rows, _) = app.render(BIG, Some(T0));
    let pane = pane_rows(&rows, "Waiting for approval (0)").join(" ");
    assert!(!pane.contains("first fill"), "{pane}");
}

#[test]
fn an_open_procedure_says_its_packages_and_what_approve_does() {
    let s = status(
        vec![real_plan(ID_A, State::Pending, "1 package: openssl")],
        &[],
    );
    let (mut app, _) = app_after(vec![Ok(s)], Local::default());
    app.open(ID_A.to_string());
    let (rows, _) = app.render(BIG, Some(T0));
    let all = screen(&rows);
    assert!(
        rows[1]
            .as_str()
            .starts_with("| Packages: 1 package: openssl "),
        "{all}"
    );
    let lines: Vec<&str> = rows
        .iter()
        .map(|r| r.as_str().trim_end_matches('|').trim_end())
        .collect();
    let at = lines
        .iter()
        .position(|l| *l == "| To read it in full and approve it, leave this screen and type:")
        .unwrap_or_else(|| panic!("{all}"));
    assert_eq!(lines[at + 1], format!("|     pezate approve {ID_A}"));
}

#[test]
fn an_open_second_stage_says_what_the_command_shows() {
    let s = status(
        vec![real_plan(ID_B, State::AwaitingSecond, "1 package: openssl")],
        &[],
    );
    let (mut app, _) = app_after(vec![Ok(s)], Local::default());
    let lines: Vec<String> = app
        .model
        .open_lines(ID_B, false)
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    assert_eq!(lines[0], "Packages: 1 package: openssl");
    let said = lines
        .iter()
        .position(|l| {
            l == "It waits for its second stage. The command below shows only the marked steps, \
                  one at a time; any answer other than yes rejects the whole plan. To go on, \
                  leave this screen and type:"
        })
        .unwrap_or_else(|| panic!("{lines:#?}"));
    let typed = lines
        .iter()
        .position(|l| *l == format!("    pezate approve --dangerous {ID_B}"))
        .unwrap_or_else(|| panic!("{lines:#?}"));
    assert_eq!(said + 1, typed);
    // The command shows the marked steps only: nothing says otherwise,
    // in the lines nor on the drawn page.
    assert!(!lines.iter().any(|l| l.contains("in full")), "{lines:#?}");
    app.open(ID_B.to_string());
    let (rows, _) = app.render(BIG, Some(T0));
    // The page's text with the frame taken off and the rows joined, so
    // that words broken over two rows are found.
    let page = rows[1..rows.len() - 2]
        .iter()
        .map(|r| {
            r.as_str()
                .trim_start_matches('|')
                .trim_end_matches('|')
                .trim()
        })
        .collect::<Vec<_>>()
        .join(" ");
    assert!(!page.contains("in full"), "{page}");
    let said = page.find(
        "any answer other than yes rejects the whole plan. To go on, leave this screen and type:",
    );
    let typed = page.find(&format!("pezate approve --dangerous {ID_B}"));
    assert!(said.is_some() && said < typed, "{page}");
}

/// With approvals offered, an open plan that waits for an approval
/// says the keys or the Menu entry to use, never a line to type after
/// leaving the screen; in English and in Japanese.
#[test]
fn an_open_plan_points_to_the_keys_or_the_menu_when_approvals_are_offered() {
    use pezate_i18n::Lang;
    let s = status(
        vec![
            real_plan(ID_A, State::Pending, "1 package: openssl"),
            real_plan(ID_B, State::AwaitingSecond, "1 package: curl"),
        ],
        &[],
    );
    for lang in [Lang::En, Lang::Ja] {
        let (mut app, _) = app_after(vec![Ok(s.clone())], Local::default());
        app.set_lang(lang);
        let pending: Vec<String> = app
            .model
            .open_lines(ID_A, true)
            .iter()
            .map(|t| t.as_str().to_string())
            .collect();
        let second: Vec<String> = app
            .model
            .open_lines(ID_B, true)
            .iter()
            .map(|t| t.as_str().to_string())
            .collect();
        for lines in [&pending, &second] {
            assert!(
                !lines
                    .iter()
                    .any(|l| l.contains("pezate approve") || l.contains("pezate reject")),
                "{lines:#?}"
            );
        }
        let (keys, menu) = match lang {
            Lang::Ja => (
                "a \u{3067}\u{5168}\u{90e8}\u{3092}\u{8aad}\u{3093}\u{3067}\u{627f}\u{8a8d}\u{3001}x \u{3067}\u{5374}\u{4e0b}\u{3067}\u{304d}\u{307e}\u{3059}\u{3002}",
                "2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{3092}\u{5f85}\u{3063}\u{3066}\u{3044}\u{307e}\u{3059}\u{3002}q \u{3067}\u{623b}\u{308a}\u{3001}m \u{306e}\u{30e1}\u{30cb}\u{30e5}\u{30fc}\u{304b}\u{3089}\u{300c}2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{300d}\u{3092}\u{9078}\u{3093}\u{3067}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}\u{5374}\u{4e0b}\u{3059}\u{308b}\u{306b}\u{306f}\u{3001}\u{540c}\u{3058}\u{30e1}\u{30cb}\u{30e5}\u{30fc}\u{306e}\u{300c}\u{5374}\u{4e0b}\u{3059}\u{308b}\u{300d}\u{3092}\u{9078}\u{3073}\u{307e}\u{3059}\u{3002}",
            ),
            _ => (
                "Press a to read it in full and approve it, or x to reject it.",
                "It waits for its second approval. Press q, then m, and choose Second approval. To reject it, choose Reject there.",
            ),
        };
        assert_eq!(
            pending.last().map(String::as_str),
            Some(keys),
            "{pending:#?}"
        );
        assert_eq!(second.last().map(String::as_str), Some(menu), "{second:#?}");
        // The open page shows it.
        app.allow_approvals();
        app.open(ID_B.to_string());
        let (rows, _) = app.render(BIG, Some(T0));
        assert!(!screen(&rows).contains("pezate approve --dangerous"));
    }
}

/// The help says how `no` differs from the command, and the too-small
/// line says the screen comes back, in English and in Japanese.
#[test]
fn the_help_of_the_second_approval_and_the_too_small_line() {
    use pezate_i18n::Lang;
    assert_eq!(
        t(Lang::En, HELP_APPROVE[6].1),
        "In the dashboard, answering no to a step of the second approval only goes back. With pezate approve --dangerous, it rejects the whole plan."
    );
    assert_eq!(
        t(Lang::Ja, HELP_APPROVE[6].1),
        "\u{30c0}\u{30c3}\u{30b7}\u{30e5}\u{30dc}\u{30fc}\u{30c9}\u{3067}\u{306f}\u{3001}2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{306e}\u{30b9}\u{30c6}\u{30c3}\u{30d7}\u{306b}\u{300c}\u{3044}\u{3044}\u{3048}\u{300d}\u{3068}\u{7b54}\u{3048}\u{3066}\u{3082}\u{3001}\u{623b}\u{308b}\u{3060}\u{3051}\u{3067}\u{3059}\u{3002}pezate approve --dangerous \u{3067}\u{306f}\u{3001}\u{8a08}\u{753b}\u{5168}\u{4f53}\u{3092}\u{5374}\u{4e0b}\u{3057}\u{307e}\u{3059}\u{3002}"
    );
    assert!(!HELP_APPROVE
        .iter()
        .any(|(_, l)| l.contains("typed after you leave")));
    assert_eq!(
        TOO_SMALL,
        "The terminal is too small: the live view needs at least 80x24. Make it larger and the screen comes back."
    );
    assert!(t(Lang::Ja, TOO_SMALL).ends_with(
        "\u{5e83}\u{3052}\u{308b}\u{3068}\u{3001}\u{5143}\u{306e}\u{753b}\u{9762}\u{306b}\u{623b}\u{308a}\u{307e}\u{3059}\u{3002}"
    ));
    // The Japanese of the UX review of the dashboard's texts.
    for (en, ja) in [
        (h::UNIT_NEVER_RAN, "\u{4e00}\u{5ea6}\u{3082}\u{52d5}\u{3044}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}"),
        (HEAD_LEVEL_NONE, "\u{4fdd}\u{8b77}\u{30ec}\u{30d9}\u{30eb}: \u{5206}\u{304b}\u{308a}\u{307e}\u{305b}\u{3093}\u{ff08}\u{5b9f}\u{884c}\u{5f79}\u{304b}\u{3089}\u{306e}\u{5831}\u{544a}\u{304c}\u{3042}\u{308a}\u{307e}\u{305b}\u{3093}\u{ff09}"),
        (HELP_LINES[6].1, "  m  \u{30e1}\u{30cb}\u{30e5}\u{30fc}\u{ff08}\u{9078}\u{3093}\u{3060}\u{8a08}\u{753b}\u{3068}\u{3001}\u{3053}\u{306e}\u{30b5}\u{30fc}\u{30d0}\u{30fc}\u{306b}\u{5bfe}\u{3057}\u{3066}\u{3067}\u{304d}\u{308b}\u{64cd}\u{4f5c}\u{ff09}"),
        (OPEN_SECOND, "2 \u{56de}\u{76ee}\u{306e}\u{627f}\u{8a8d}\u{3092}\u{5f85}\u{3063}\u{3066}\u{3044}\u{307e}\u{3059}\u{3002}\u{4e0b}\u{306e}\u{30b3}\u{30de}\u{30f3}\u{30c9}\u{306f}\u{3001}\u{5370}\u{306e}\u{4ed8}\u{3044}\u{305f}\u{30b9}\u{30c6}\u{30c3}\u{30d7}\u{3060}\u{3051}\u{3092} 1 \u{3064}\u{305a}\u{3064}\u{8868}\u{793a}\u{3057}\u{307e}\u{3059}\u{3002}1 \u{3064}\u{3067}\u{3082} yes \u{4ee5}\u{5916}\u{3067}\u{7b54}\u{3048}\u{308b}\u{3068}\u{3001}\u{8a08}\u{753b}\u{5168}\u{4f53}\u{304c}\u{5374}\u{4e0b}\u{3055}\u{308c}\u{307e}\u{3059}\u{3002}\u{9032}\u{3081}\u{308b}\u{306b}\u{306f}\u{3001}\u{3053}\u{306e}\u{753b}\u{9762}\u{3092}\u{51fa}\u{3066}\u{6b21}\u{3092}\u{5165}\u{529b}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}:"),
    ] {
        assert_eq!(t(Lang::Ja, en), ja, "{en}");
    }
}

#[test]
fn a_unit_that_never_ran_is_no_value_and_a_failure_is_stop() {
    let line = |u: Option<units::UnitLast>| {
        let local = Local {
            units: Units {
                fetch: u,
                scan: u,
                ..Units::default()
            },
            ..Local::default()
        };
        let (app, _) = app_after(vec![Ok(status(vec![], &[]))], local);
        let lines: Vec<String> = app
            .model
            .flow_lines()
            .iter()
            .map(|t| t.as_str().to_string())
            .collect();
        (lines[1].clone(), lines[4].clone())
    };
    assert_eq!(
        line(Some(ran(None, "success"))),
        (
            "- Collector  never ran".to_string(),
            "- Scanner  never ran".to_string()
        )
    );
    let (c, s) = line(Some(ran(None, "start-limit-hit")));
    assert_eq!(c, "STOP Collector  never ran; now: start-limit-hit");
    assert_eq!(s, "STOP Scanner  never ran; now: start-limit-hit");
    let (c, _) = line(Some(ran(Some(T0 - 86_400), "exit-code")));
    assert_eq!(c, "STOP Collector  01-14 08:00Z failed (exit-code)");
    let (c, _) = line(Some(ran(Some(T0 - 60), "start-limit-hit")));
    assert_eq!(c, "STOP Collector  07:59Z; now: start-limit-hit");
    let running = units::UnitLast {
        active_state: "activating",
        result: "success",
        started: Some(T0 - 600),
        exited: None,
        left_inactive: None,
    };
    let (c, _) = line(Some(running));
    assert_eq!(c, "OK Collector  running since 07:50Z");
    let (c, _) = line(None);
    assert_eq!(c, "- Collector  unknown");
}

/// With approvals offered, `a` and `x` in an open procedure that waits
/// for its first approval read it to approve and reject it, the key
/// line and the help say so; in any other state, and without approvals,
/// they do nothing. The way back from the lines of a refusal is `q`.
#[test]
fn a_and_x_decide_only_a_pending_plan_when_approvals_are_offered() {
    let s = status(
        vec![
            real_plan(ID_A, State::Pending, "1 package: openssl"),
            real_plan(ID_B, State::AwaitingSecond, "1 package: openssl"),
        ],
        &[],
    );
    let (mut app, _) = app_after(vec![Ok(s.clone())], Local::default());
    app.open(ID_A.to_string());
    assert_eq!(app.key(Key::Char('a')), Action::None);
    assert_eq!(app.key(Key::Char('x')), Action::None);
    let (rows, _) = app.render(BIG, Some(T0));
    assert!(!screen(&rows).contains(approve::KEYS_OPEN));
    let (mut app, _) = app_after(vec![Ok(s)], Local::default());
    app.allow_approvals();
    app.open(ID_A.to_string());
    let (rows, _) = app.render(BIG, Some(T0));
    assert!(
        screen(&rows).contains(approve::KEYS_OPEN),
        "{}",
        screen(&rows)
    );
    assert_eq!(
        app.key(Key::Char('a')),
        Action::ReadApprove(ID_A.to_string())
    );
    let hash = app.model.plan(ID_A).unwrap().plan_hash.clone();
    assert_eq!(
        app.key(Key::Char('x')),
        Action::Reject(ID_A.to_string(), hash)
    );
    app.open(ID_B.to_string());
    assert_eq!(app.key(Key::Char('a')), Action::None);
    assert_eq!(app.key(Key::Char('x')), Action::None);
    // The lines of a refusal, then back to the panes.
    app.after_decision(ID_A, approve::Outcome::Notice(vec!["refused".into()]));
    let (rows, _) = app.render(BIG, Some(T0));
    assert!(screen(&rows).contains("| refused"), "{}", screen(&rows));
    assert_eq!(app.key(Key::Char('a')), Action::None);
    app.key(Key::Char('q'));
    assert!(matches!(app.screen, Screen::Main));
    // A decision made is an event of the plan.
    app.after_decision(
        ID_A,
        approve::Outcome::Done {
            event: Some(approve::EV_APPROVED),
        },
    );
    assert!(matches!(app.screen, Screen::Main));
    assert!(app
        .model
        .events
        .iter()
        .any(|e| e.text == approve::EV_APPROVED));
    // The help says what the keys do, not that the screen only reads.
    let help = app.help_lines().join("\n");
    assert!(!help.contains("This screen only reads"), "{help}");
    assert!(
        help.contains("a reads it in full here, x rejects it"),
        "{help}"
    );
}

#[path = "dashboard_menu_tests.rs"]
mod menu_tests;

#[path = "dashboard_ja_tests.rs"]
mod ja_tests;

#[path = "dashboard_look_tests.rs"]
mod look_tests;

#[path = "dashboard_search_tests.rs"]
mod search_tests;

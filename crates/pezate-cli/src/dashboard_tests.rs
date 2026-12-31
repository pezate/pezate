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
            ..Local::default()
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
    assert!(rows[23].starts_with(" q Quit  r Refresh  Enter Open  Tab Next pane  ? Help"));
    assert!(rows[23].contains("updated 08:00:05Z"), "{}", rows[23]);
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
    assert_eq!(
        NARROW_LINE,
        "The live view needs a terminal of at least 80x24."
    );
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
    assert!(all.contains("WARN Warnings: 1"), "{all}");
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
    assert!(all.iter().any(|f| f.iter().any(|r| r.contains("- Help -"))));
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
    for k in [
        Key::Char('a'),
        Key::Char('x'),
        Key::Char('y'),
        Key::Enter,
        Key::Esc,
    ] {
        assert_eq!(app.key(k), Action::None, "{k:?}");
    }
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
    assert!(server
        .iter()
        .any(|l| l.starts_with("  Warning: polkit_rules_outdated")));
    let flow: Vec<String> = m
        .flow_lines()
        .iter()
        .map(|t| t.as_str().to_string())
        .collect();
    // The lines `status` prints for the two units.
    let units = crate::status::units::human(&Units::default());
    let fetch = units.lines().next().unwrap();
    assert!(fetch.starts_with("Last fetch: "), "{units}");
    assert!(flow.iter().any(|l| l.ends_with(fetch)), "{flow:?}");
    let scan = units.lines().nth(1).unwrap();
    assert!(scan.starts_with("Last scan: "), "{units}");
    assert!(flow.iter().any(|l| l.ends_with(scan)), "{flow:?}");
    assert!(flow
        .iter()
        .any(|l| l.contains("Newest plan: 2027-01-15T07:00:00Z")));
    // The columns hold the list's values.
    let (header, rows) = m.waiting_lines();
    assert_eq!(
        header
            .unwrap()
            .as_str()
            .split_whitespace()
            .collect::<Vec<_>>(),
        ["ID", "PACKAGES", "EXPIRES", "STATE"]
    );
    let one = rows[0].as_str();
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
    assert!(rows[1].as_str().contains("awaiting_second"));
    // A value neither command has is not made up.
    let mut no_count = s.clone();
    no_count.plans[0].summary = None;
    let mut fake = Fake::one(no_count);
    let mut m = Model::new();
    m.update(read(&mut fake), &fake);
    let (_, rows) = m.waiting_lines();
    assert!(
        rows[0].as_str().starts_with("pp-one  -"),
        "{}",
        rows[0].as_str()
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
    // No translation layer on this line: every fixed text is in the
    // source as it is shown.
    assert!(include_str!("dashboard.rs").is_ascii());
    for line in HELP_LINES {
        assert!(line.is_ascii(), "{line}");
    }
}

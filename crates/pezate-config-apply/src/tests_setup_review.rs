// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the check value, of what was looked at, and of the review by
//! the setup's draw-only role ([`crate::from_setup::review`]), with the
//! fake system of `tests_from_setup.rs` and a fake role: no process is
//! started and no socket is opened.

use std::time::Instant;

use pezate_review::frame;

use super::*;
use crate::from_setup::review::*;

/// What the fake role answers once the review was sent.
#[derive(Clone)]
enum Reply {
    /// The `CNFM` that answers the review sent.
    Confirm,
    /// These bytes, then the end of the stream.
    Bytes(Vec<u8>),
    /// These bytes, then nothing until the deadline.
    Slow(Vec<u8>),
    /// The `CNFM` that answers the review sent, with one bit of its
    /// payload turned at this index from the end.
    Turned(usize),
}

struct RoleState {
    reply: Reply,
    /// Everything root sent.
    sent: Vec<u8>,
    /// What is left of the answer.
    left: Option<Vec<u8>>,
    stops: usize,
    stop_ok: bool,
    /// How much the terminal had shown at the stop.
    shown_at_stop: Option<usize>,
    /// How much the terminal had shown when the review was sent.
    shown_at_send: Option<usize>,
    /// Run when the answer is first read: the person is reading.
    while_reading: Option<Box<dyn FnMut()>>,
    term: Rc<RefCell<TermState>>,
}

struct FakeRole(Rc<RefCell<RoleState>>);

fn frame_of(tag: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// The review in what root sent: one `REVW` frame and nothing else.
fn sent_review(sent: &[u8]) -> pezate_review::Review {
    assert_eq!(&sent[..4], &frame::REVIEW);
    let len = u32::from_be_bytes(sent[4..8].try_into().unwrap()) as usize;
    assert_eq!(sent.len(), 8 + len, "one frame");
    frame::decode_review(&sent[8..]).unwrap()
}

impl DrawRole for FakeRole {
    fn send(&mut self, bytes: &[u8], deadline: Instant) -> Result<(), ()> {
        let mut st = self.0.borrow_mut();
        // A deadline, and no longer than the one for sending.
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(left <= SEND_TIMEOUT && !left.is_zero());
        assert_eq!(st.stops, 0, "sent to a stopped role");
        let shown = st.term.borrow().shown.len();
        st.shown_at_send = Some(shown);
        st.sent.extend_from_slice(bytes);
        Ok(())
    }
    fn read_exact(&mut self, buf: &mut [u8], deadline: Instant) -> Result<(), ReadEnd> {
        let mut st = self.0.borrow_mut();
        assert_eq!(st.stops, 0, "read from a stopped role");
        // The whole time, and no longer.
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(left <= REVIEW_TIMEOUT);
        assert!(left + std::time::Duration::from_secs(60) > REVIEW_TIMEOUT);
        if st.left.is_none() {
            if let Some(h) = st.while_reading.as_mut() {
                h();
            }
            let rv = sent_review(&st.sent);
            let right = frame::confirm_payload(rv.question(), rv.check());
            st.left = Some(match st.reply.clone() {
                Reply::Confirm => frame_of(frame::CONFIRM, &right),
                Reply::Turned(from_end) => {
                    let mut p = right;
                    let at = p.len() - 1 - from_end;
                    p[at] ^= 1;
                    frame_of(frame::CONFIRM, &p)
                }
                Reply::Bytes(b) | Reply::Slow(b) => b,
            });
        }
        let slow = matches!(st.reply, Reply::Slow(_));
        let have = st.left.as_mut().unwrap();
        if have.len() < buf.len() {
            have.clear();
            return Err(if slow {
                ReadEnd::Timeout
            } else {
                ReadEnd::Closed
            });
        }
        let rest = have.split_off(buf.len());
        buf.copy_from_slice(have);
        *have = rest;
        Ok(())
    }
    fn stop(&mut self) -> Result<(), ()> {
        let mut st = self.0.borrow_mut();
        st.stops += 1;
        let shown = st.term.borrow().shown.len();
        st.shown_at_stop.get_or_insert(shown);
        if st.stop_ok {
            Ok(())
        } else {
            Err(())
        }
    }
}

type Role = Rc<RefCell<RoleState>>;

fn give_role(sys: &Sys, reply: Reply) -> Role {
    let role = Rc::new(RefCell::new(RoleState {
        reply,
        sent: Vec::new(),
        left: None,
        stops: 0,
        stop_ok: true,
        shown_at_stop: None,
        shown_at_send: None,
        while_reading: None,
        term: sys.term.clone(),
    }));
    *sys.draw.borrow_mut() = Some(Box::new(FakeRole(role.clone())));
    role
}

fn the_bundle() -> String {
    bundle_json(&base_of(CURRENT), PROPOSED, Some(KEY), "en")
}

/// An environment with a person, and a system that has a draw-only
/// role which answers `reply`; root's own question is answered with
/// `answers`.
fn with_role(reply: Reply, answers: &[&str]) -> (Env, Sys, Role) {
    let env = approver_env(Some(CURRENT));
    let sys = approver_sys(&env, answers, frame(PUB1, "alice"));
    let role = give_role(&sys, reply);
    (env, sys, role)
}

fn detail(o: &Outcome) -> Option<&'static str> {
    o.result.as_ref().err().and_then(|e| e.detail)
}

/// Every file below the base with `base` taken out of the paths and
/// the contents, so that two environments can be compared.
fn relative(env: &Env) -> Vec<(String, Option<String>)> {
    let base = env.base.to_str().unwrap();
    env.snapshot()
        .into_iter()
        .map(|(p, c)| {
            (
                p.to_str().unwrap().replace(base, "BASE"),
                c.map(|c| String::from_utf8_lossy(&c).replace(base, "BASE")),
            )
        })
        .collect()
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// --- the review, the stop, root's own question ---------------------------

#[test]
fn a_confirmed_review_and_root_s_y_write_what_the_line_form_writes() {
    let (env, sys, role) = with_role(Reply::Confirm, &["y"; 8]);
    let o = run_with(&env, &sys, &the_bundle());
    o.result.as_ref().unwrap();
    let st = role.borrow();
    // The role was stopped once, and root wrote nothing on the terminal
    // before that: neither while the role had it nor before.
    assert_eq!(st.stops, 1);
    assert_eq!(st.shown_at_send, Some(0));
    assert_eq!(st.shown_at_stop, Some(0));
    let shown = sys.shown();
    let fingerprint = pub1_fingerprint();
    let rv = sent_review(&st.sent);
    let code = check_code(rv.check().setup_bytes().unwrap());
    // The AI key, the approver's key, the copy, pezate.toml, the rules
    // and the marker.
    let files = 6;
    // Root's own lines, first on the terminal, then every line asked
    // on its own in line form, and its one question.
    let expected = format!(
        "{FINAL_HEADING}\n\n\
         Approval key:     {fingerprint}\n\
         AI destination:   ai.example.invalid\n\
         Protection level: not declared (treated as Protect-2)\n\
         Files to write:   {files}   check code {code} (as on the review screen)\n\n"
    );
    assert!(shown.starts_with(&expected), "{shown}\n--\n{expected}");
    let list = &shown[expected.len()..];
    let items = line_form_items();
    assert!(!items.is_empty());
    let mut want = format!("{}\n", list_heading(items.len()));
    for item in &items {
        want.push('\n');
        want.push_str(item);
    }
    want.push('\n');
    want.push_str(FINAL_PROMPT);
    assert!(list.starts_with(&want), "{list}\n--\n{want}");
    assert_eq!(shown.matches(FINAL_PROMPT).count(), 1);
    // None of the line form's questions was asked.
    assert!(!shown.contains(SCREEN_HEADER), "{shown}");
    assert!(!shown.contains(WHOLE_PROMPT), "{shown}");
    assert!(!shown.contains(MARK_PROMPT), "{shown}");
    assert!(!shown.contains(LEVEL_PROMPT), "{shown}");
    // The same files as a run in line form, byte for byte.
    let env2 = approver_env(Some(CURRENT));
    let sys2 = approver_sys(&env2, &["y"; 32], frame(PUB1, "alice"));
    let o2 = run_with(&env2, &sys2, &the_bundle());
    o2.result.as_ref().unwrap();
    assert_eq!(relative(&env), relative(&env2));
    assert_eq!(std::fs::read_to_string(env.key_path()).unwrap(), KEY);
    // The lines after the writes are the same too.
    let tail = |o: &Outcome, e: &Env| o.out.replace(e.base.to_str().unwrap(), "BASE");
    assert_eq!(tail(&o, &env), tail(&o2, &env2));
}

/// The texts the line form writes above each question of one line
/// ("[n/m] ..." with its notes), taken from what it showed: the same
/// run without a role.
fn line_form_items() -> Vec<String> {
    let env = approver_env(Some(CURRENT));
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    run_with(&env, &sys, &the_bundle()).result.unwrap();
    let shown = sys.shown().replace(LEVEL_PROMPT, MARK_PROMPT);
    let mut out = Vec::new();
    let mut parts: Vec<&str> = shown.split(&format!("\n{MARK_PROMPT}")).collect();
    // What follows the last question is not a line of its own.
    parts.pop();
    for part in parts {
        if let Some(at) = part.rfind("\n[") {
            out.push(part[at + 1..].to_string());
        }
    }
    out
}

/// The rows of the review up to the list of files are the text of the
/// screen in line form, line for line (the line that says the lines are
/// asked one at a time is the heading of the list root asks once); then
/// the files with their bytes.
#[test]
fn the_review_shows_what_the_line_form_shows_and_the_files() {
    let (env, sys, role) = with_role(Reply::Confirm, &["y"; 8]);
    run_with(&env, &sys, &the_bundle()).result.unwrap();
    let st = role.borrow();
    let rv = sent_review(&st.sent);
    assert_eq!(rv.question(), pezate_review::QuestionKind::SetupWrite);
    let rows = rv.rows();
    let at = rows.iter().position(|r| r.text() == FILES_HEADING).unwrap();
    let mut screen = String::new();
    for r in &rows[..at] {
        assert!(r.values().is_empty());
        screen.push_str(r.text());
        screen.push('\n');
    }
    // The line form, its questions taken out.
    let env2 = approver_env(Some(CURRENT));
    let sys2 = approver_sys(&env2, &["y"; 32], frame(PUB1, "alice"));
    run_with(&env2, &sys2, &the_bundle()).result.unwrap();
    let mut lines = sys2.shown();
    for prompt in [MARK_PROMPT, LEVEL_PROMPT, WHOLE_PROMPT, UNCHANGED_PROMPT] {
        lines = lines.replace(prompt, "");
    }
    let items = line_form_items();
    let count = lines
        .lines()
        .find(|l| l.starts_with("pezate now asks about "))
        .unwrap()
        .to_string();
    assert!(count.starts_with(&format!("pezate now asks about {} lines", items.len())));
    lines = lines.replace(&count, &list_heading(items.len()));
    assert!(lines.starts_with(&screen), "{lines}\n--\n{screen}");
    assert!(screen.contains(&pub1_fingerprint()), "{screen}");
    assert!(screen.contains(KEY_LINE));
    assert!(screen.contains("[DESTINATION]"), "{screen}");
    // Sentences of pezate's own are fixed rows; the diff's lines and a
    // line with a value in it are data.
    use pezate_review::RowKind;
    let kind_of = |text: &str| {
        rows[..at]
            .iter()
            .find(|r| r.text().trim_start() == text)
            .map(|r| r.kind())
    };
    assert_eq!(kind_of(SCREEN_HEADER), Some(RowKind::Fixed));
    assert_eq!(kind_of(KEY_LINE), Some(RowKind::Fixed));
    for r in &rows[..at] {
        if r.text().contains("ai.example.invalid") || r.text().contains("alice") {
            assert_eq!(r.kind(), RowKind::Data, "{}", r.text());
        }
    }
    // The files: each path once, the written bytes line for line, the
    // AI key by its path only.
    let base = env.base.to_str().unwrap();
    let rendered: Vec<String> = rows[at..]
        .iter()
        .map(|r| {
            let mut t = r.text().to_string();
            for (n, v) in r.values() {
                t = t.replace(&format!("{{{n}}}"), v);
            }
            t
        })
        .collect();
    let all = rendered.join("\n");
    let toml = std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap();
    assert!(
        all.contains(&format!(
            "{base}/etc/pezate/pezate.toml ({} bytes):",
            toml.len()
        )),
        "{all}"
    );
    for line in toml.lines() {
        assert!(
            rendered.iter().any(|r| *r == format!("    {line}")),
            "{line}"
        );
    }
    let rules = std::fs::read_to_string(env.p("rules.d/50-pezate.rules")).unwrap();
    for line in rules.lines().filter(|l| l.is_ascii()) {
        assert!(
            rendered.iter().any(|r| *r == format!("    {line}")),
            "{line}"
        );
    }
    assert!(all.contains(&format!(
        "{base}/etc/pezate/ai.d/api-key: the AI key (not shown)"
    )));
    assert!(all.contains(&format!(
        "{base}/etc/pezate/pezate.toml.before-setup: a copy of the pezate.toml in place now ({} bytes, not listed)",
        CURRENT.len()
    )));
    assert!(all.contains(&format!("{base}/etc/pezate/signers.d/")));
    assert!(all.contains(PUB1));
    // The facts root prints again, and last the check code.
    assert!(all.contains(&format!("Approval key:     {}", pub1_fingerprint())));
    assert!(all.contains("AI destination:   ai.example.invalid"));
    let code = check_code(rv.check().setup_bytes().unwrap());
    assert_eq!(
        rendered.last().unwrap(),
        &format!("Check code: {code} (the same code is printed there)")
    );
    assert_eq!(rendered[rendered.len() - 2], AFTER_SCREEN);
    assert_eq!(rendered[rendered.len() - 3], PLAIN_ON_PURPOSE);
}

/// Neither the AI key nor the nonce is in anything sent to the role, on
/// the terminal or in the output; the fingerprint of the approval key
/// is in the review and in root's lines.
#[test]
fn the_key_and_the_nonce_are_in_nothing_sent_or_shown() {
    let (env, sys, role) = with_role(Reply::Confirm, &["y"; 8]);
    sys.nonce.set(Some(0xA7));
    let o = run_with(&env, &sys, &the_bundle());
    o.result.as_ref().unwrap();
    let st = role.borrow();
    assert!(st.sent.len() > 500);
    assert!(!contains(&st.sent, KEY.as_bytes()));
    assert!(!contains(&st.sent, &KEY.as_bytes()[..12]));
    assert!(!contains(&st.sent, &[0xA7; 8]));
    assert!(contains(&st.sent, pub1_fingerprint().as_bytes()));
    for text in [sys.shown(), o.out.clone()] {
        assert!(!text.contains(KEY), "{text}");
        assert!(!text.as_bytes().windows(8).any(|w| w == [0xA7; 8]));
    }
    assert!(sys.shown().contains(&pub1_fingerprint()));
    for line in sys.audit.borrow().iter() {
        assert!(!line.contains(KEY));
    }
}

/// The same key and the same answers give another check value in each
/// run: the nonce is new each time.
#[test]
fn the_same_key_gives_another_check_value_in_each_run() {
    let h_of = |nonce: u8| {
        let (env, sys, role) = with_role(Reply::Bytes(frame_of(STOP, b"left")), &[]);
        sys.nonce.set(Some(nonce));
        // The same paths in both runs would be needed to compare the
        // values; so the paths are taken out by comparing within one
        // environment below. Here: the value as sent.
        let o = run_with(&env, &sys, &the_bundle());
        assert_eq!(code(&o), "declined");
        let rv = sent_review(&role.borrow().sent);
        (env, *rv.check().setup_bytes().unwrap())
    };
    let (_e1, a) = h_of(1);
    let (_e2, b) = h_of(2);
    assert_ne!(a, b);
    // Within one set of files: only the nonce differs.
    let files = |key: &'static [u8]| {
        vec![
            Planned {
                path: "/etc/pezate/ai.d/api-key".to_string(),
                bytes: key,
                kind: FileKind::Key,
            },
            Planned {
                path: "/etc/pezate/pezate.toml".to_string(),
                bytes: b"[allow]\n",
                kind: FileKind::Shown,
            },
        ]
    };
    let h =
        |key: &'static [u8], n: u8| *Manifest::of(&files(key), &Nonce::new([n; 32])).unwrap().h();
    assert_eq!(h(b"k1", 1), h(b"k1", 1));
    assert_ne!(h(b"k1", 1), h(b"k1", 2));
    assert_ne!(h(b"k1", 1), h(b"k2", 1));
    // Without a key file, the nonce changes nothing: every other file
    // is in the value by its plain hash.
    let plain = |n: u8| {
        let f = files(b"k1");
        *Manifest::of(&f[1..], &Nonce::new([n; 32])).unwrap().h()
    };
    assert_eq!(plain(1), plain(2));
    assert_eq!(format!("{:?}", Nonce::new([7; 32])), "Nonce(not shown)");
}

/// No random bytes: nothing is shown, asked or written.
#[test]
fn without_a_nonce_nothing_is_written() {
    for draw in [false, true] {
        let env = approver_env(Some(CURRENT));
        let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
        let role = draw.then(|| give_role(&sys, Reply::Confirm));
        sys.nonce.set(None);
        let before = env.snapshot();
        let o = run_with(&env, &sys, &the_bundle());
        assert_eq!(code(&o), "io");
        assert_eq!(env.snapshot(), before);
        assert_eq!(sys.asked(), 0);
        if let Some(r) = role {
            assert!(r.borrow().sent.is_empty());
            assert_eq!(r.borrow().stops, 1);
        }
    }
}

/// Root's own question: only `y` writes. Enter alone, which approves a
/// line of the line form, does not; nor does what was typed before the
/// question was on the screen.
#[test]
fn only_y_to_root_s_own_question_writes() {
    for answer in [
        Some(""),
        Some("Yes"),
        Some("YES"),
        Some("Y"),
        Some("n"),
        Some(" y"),
        None,
    ] {
        let (env, sys, role) = with_role(Reply::Confirm, &[]);
        sys.term.borrow_mut().answers = vec![answer.map(str::to_string)];
        let before = env.snapshot();
        let o = run_with(&env, &sys, &the_bundle());
        assert_eq!(code(&o), "declined", "{answer:?}");
        assert_eq!(detail(&o), None);
        assert_eq!(env.snapshot(), before, "{answer:?}");
        assert_eq!(sys.asked(), 1, "asked once");
        assert!(sys
            .shown()
            .ends_with(&format!("{FINAL_PROMPT}{DECLINED_LINE}\n")));
        assert_eq!(role.borrow().stops, 1);
        assert!(sys.audit.borrow().is_empty());
    }
    // Typed while the role still drew, and typed in the first moment
    // of the question: both dropped; the answer read is the one after.
    let (env, sys, _role) = with_role(Reply::Confirm, &["n"]);
    {
        let mut t = sys.term.borrow_mut();
        t.ahead.push((0, "y".to_string()));
        t.in_quiet.push((0, "y".to_string()));
    }
    let before = env.snapshot();
    let o = run_with(&env, &sys, &the_bundle());
    assert_eq!(code(&o), "declined");
    assert_eq!(env.snapshot(), before);
    let calls = sys.term.borrow().calls.clone();
    let read = calls.iter().position(|c| *c == "read").unwrap();
    assert_eq!(
        &calls[..=read],
        &[
            "flush_input",
            "write",
            "flush_input",
            "write",
            "flush_output",
            "wait",
            "flush_input",
            "read"
        ]
    );
    // Not a terminal: nothing is asked.
    let (env, sys, _role) = with_role(Reply::Confirm, &["y"]);
    sys.term.borrow_mut().not_tty = true;
    let before = env.snapshot();
    assert_eq!(code(&run_with(&env, &sys, &the_bundle())), "declined");
    assert_eq!(env.snapshot(), before);
    assert_eq!(sys.asked(), 0);
}

/// Anything from the role but the one right `CNFM` writes nothing, and
/// root's own question is not asked. The role is stopped all the same.
#[test]
fn anything_but_the_right_confirm_writes_nothing() {
    let over = {
        let mut f = frame::CONFIRM.to_vec();
        f.extend_from_slice(&513u32.to_be_bytes());
        f.extend_from_slice(&[0u8; 513]);
        f
    };
    let huge = {
        let mut f = frame::CONFIRM.to_vec();
        f.extend_from_slice(&u32::MAX.to_be_bytes());
        f
    };
    let cases: Vec<(&str, Reply, &str)> = vec![
        ("last byte", Reply::Turned(0), ROLE_MISMATCH),
        ("read to the end", Reply::Turned(1), ROLE_MISMATCH),
        ("a byte of H", Reply::Turned(2), ROLE_MISMATCH),
        ("first byte of H", Reply::Turned(33), ROLE_MISMATCH),
        ("the question", Reply::Turned(34), ROLE_MISMATCH),
        (
            "empty confirm",
            Reply::Bytes(frame_of(frame::CONFIRM, b"")),
            ROLE_MISMATCH,
        ),
        ("stop", Reply::Bytes(frame_of(STOP, b"left")), ROLE_STOPPED),
        (
            "stop too small",
            Reply::Bytes(frame_of(STOP, b"too_small")),
            ROLE_STOPPED,
        ),
        (
            "stop, no reason",
            Reply::Bytes(frame_of(STOP, b"")),
            ROLE_PROTOCOL,
        ),
        (
            "stop, words",
            Reply::Bytes(frame_of(STOP, b"Left it")),
            ROLE_PROTOCOL,
        ),
        (
            "stop, long",
            Reply::Bytes(frame_of(STOP, &[b'a'; 65])),
            ROLE_PROTOCOL,
        ),
        (
            "a review back",
            Reply::Bytes(frame_of(frame::REVIEW, b"x")),
            ROLE_PROTOCOL,
        ),
        (
            "unknown tag",
            Reply::Bytes(frame_of(*b"REDY", b"")),
            ROLE_PROTOCOL,
        ),
        ("over the limit", Reply::Bytes(over), ROLE_PROTOCOL),
        ("a huge length", Reply::Bytes(huge), ROLE_PROTOCOL),
        ("closed", Reply::Bytes(Vec::new()), ROLE_CLOSED),
        (
            "half a header",
            Reply::Bytes(b"CNFM\0".to_vec()),
            ROLE_CLOSED,
        ),
        (
            "half a payload",
            Reply::Bytes(frame_of(frame::CONFIRM, &[1; 40])[..20].to_vec()),
            ROLE_CLOSED,
        ),
        ("no answer", Reply::Slow(Vec::new()), ROLE_TIMEOUT),
        (
            "half, then nothing",
            Reply::Slow(b"CNFM".to_vec()),
            ROLE_TIMEOUT,
        ),
    ];
    for (name, reply, want) in cases {
        let (env, sys, role) = with_role(reply, &["y"; 8]);
        let before = env.snapshot();
        let o = run_with(&env, &sys, &the_bundle());
        assert_eq!(code(&o), "declined", "{name}");
        assert_eq!(detail(&o), Some(want), "{name}");
        assert_eq!(env.snapshot(), before, "{name}");
        assert_eq!(sys.asked(), 0, "{name}");
        assert_eq!(role.borrow().stops, 1, "{name}");
        assert_eq!(role.borrow().shown_at_stop, Some(0), "{name}");
        assert_eq!(sys.shown(), format!("{DECLINED_LINE}\n"), "{name}");
        assert!(sys.audit.borrow().is_empty(), "{name}");
        assert!(!o.progress.began, "{name}");
        // The lines that nothing was saved follow, as for a decline.
        assert!(!nothing_saved_lines(&o.result, o.progress).is_empty());
    }
}

/// A role that cannot be stopped: root asks nothing on that terminal
/// and writes nothing, whatever the role answered.
#[test]
fn a_role_that_does_not_stop_ends_the_run() {
    for reply in [Reply::Confirm, Reply::Bytes(frame_of(STOP, b"left"))] {
        let (env, sys, role) = with_role(reply, &["y"; 8]);
        role.borrow_mut().stop_ok = false;
        let before = env.snapshot();
        let o = run_with(&env, &sys, &the_bundle());
        assert_eq!(code(&o), "terminal_unwritable");
        assert_eq!(detail(&o), Some(ROLE_NOT_STOPPED));
        assert_eq!(env.snapshot(), before);
        assert_eq!(sys.asked(), 0);
        assert_eq!(sys.shown(), "");
        assert_eq!(role.borrow().stops, 1);
    }
}

/// A run that ends before the review still stops the role, and what it
/// printed meanwhile comes out after the stop.
#[test]
fn a_refusal_before_the_review_stops_the_role() {
    let (env, sys, role) = with_role(Reply::Confirm, &["y"; 8]);
    let before = env.snapshot();
    // Another base: the file changed since the setup read it.
    let o = run_with(
        &env,
        &sys,
        &bundle_json(&base_of("other"), PROPOSED, Some(KEY), "en"),
    );
    assert_eq!(code(&o), "config_changed_since_setup");
    assert_eq!(detail(&o), None);
    assert_eq!(env.snapshot(), before);
    assert_eq!(role.borrow().stops, 1);
    assert!(role.borrow().sent.is_empty());
    assert_eq!(sys.shown(), "");
}

/// A role that was handed over and did not pass the checks was stopped:
/// the line form, with one line first. One that could not be stopped:
/// nothing is asked and nothing is written.
#[test]
fn a_role_that_fails_the_checks_gives_the_line_form_or_nothing() {
    let env = approver_env(Some(CURRENT));
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.draw_handed.set(Some(true));
    run_with(&env, &sys, &the_bundle()).result.unwrap();
    let env2 = approver_env(Some(CURRENT));
    let sys2 = approver_sys(&env2, &["y"; 32], frame(PUB1, "alice"));
    run_with(&env2, &sys2, &the_bundle()).result.unwrap();
    assert_eq!(
        sys.shown(),
        format!("{DRAW_FALLBACK_LINE}\n\n{}", sys2.shown())
    );
    assert_eq!(relative(&env), relative(&env2));

    let env = approver_env(Some(CURRENT));
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    sys.draw_handed.set(Some(false));
    let before = env.snapshot();
    let o = run_with(&env, &sys, &the_bundle());
    assert_eq!(code(&o), "terminal_unwritable");
    assert_eq!(detail(&o), Some(ROLE_NOT_STOPPED));
    assert_eq!(env.snapshot(), before);
    assert_eq!(sys.asked(), 0);
    assert_eq!(sys.shown(), "");
}

/// The texts of root's last check, in English and in Japanese.
#[test]
fn the_last_check_s_texts_are_exact() {
    assert_eq!(list_heading(12), "Changes that need your approval: 12");
    assert_eq!(list_heading(1), "Changes that need your approval: 1");
    assert_eq!(
        FINAL_PROMPT,
        "Write all of this? Type y to write; Enter alone writes nothing [y/N]: "
    );
    assert_eq!(
        MORE_LINE,
        "-- {shown} of {all} lines. Enter: next lines (this does not write anything) --"
    );
    use pezate_i18n::Lang;
    let ja = |en: &str| crate::setup_texts::shown(Lang::Ja, en);
    assert_eq!(
        ja(&list_heading(12)),
        "\u{3042}\u{306a}\u{305f}\u{306e}\u{627f}\u{8a8d}\u{304c}\u{8981}\u{308b}\u{5909}\u{66f4}: 12 \u{4ef6}"
    );
    assert_eq!(
        ja(FINAL_PROMPT),
        "\u{3059}\u{3079}\u{3066}\u{66f8}\u{304d}\u{8fbc}\u{307f}\u{307e}\u{3059}\u{304b}? \u{66f8}\u{304d}\u{8fbc}\u{3080}\u{306a}\u{3089} y\u{3001}Enter \u{3060}\u{3051}\u{306a}\u{3089}\u{66f8}\u{304d}\u{8fbc}\u{307f}\u{307e}\u{305b}\u{3093} [y/N]: "
    );
    assert_eq!(
        ja(&MORE_LINE.replace("{shown}", "20").replace("{all}", "31")),
        "-- 31 \u{884c}\u{4e2d} 20 \u{884c}\u{3002}Enter \u{3067}\u{6b21}\u{3078}\u{ff08}\u{307e}\u{3060}\u{4f55}\u{3082}\u{66f8}\u{304d}\u{8fbc}\u{307f}\u{307e}\u{305b}\u{3093}\u{ff09} --"
    );
    assert_eq!(
        ja(DRAW_FALLBACK_LINE),
        "\u{5168}\u{753b}\u{9762}\u{306e}\u{8868}\u{793a}\u{3092}\u{958b}\u{3051}\u{307e}\u{305b}\u{3093}\u{3067}\u{3057}\u{305f}\u{3002}\u{3053}\u{3053}\u{304b}\u{3089}\u{6587}\u{5b57}\u{3060}\u{3051}\u{306e}\u{5f62}\u{3067}\u{7d9a}\u{3051}\u{307e}\u{3059}\u{3002}"
    );
    // The line under a page fits 80 columns in English with numbers of
    // up to three digits.
    let more = MORE_LINE.replace("{shown}", "999").replace("{all}", "999");
    assert!(pezate_i18n::width(&more) <= 80, "{more}");
    // A run in Japanese shows them on the terminal.
    let env = approver_env(Some(CURRENT));
    let sys = approver_sys(&env, &["y"], frame(PUB1, "alice"));
    give_role(&sys, Reply::Confirm);
    let proposed = PROPOSED.replace("language = \"en\"", "language = \"ja\"");
    assert!(proposed.contains("language = \"ja\""));
    let bundle = bundle_json(&base_of(CURRENT), &proposed, Some(KEY), "ja");
    run_with(&env, &sys, &bundle).result.unwrap();
    let shown = sys.shown();
    let m = line_form_items().len();
    assert!(
        shown.contains(&format!("\u{3042}\u{306a}\u{305f}\u{306e}\u{627f}\u{8a8d}\u{304c}\u{8981}\u{308b}\u{5909}\u{66f4}: {m} \u{4ef6}")),
        "{shown}"
    );
    assert!(
        shown.contains(
            "\u{3059}\u{3079}\u{3066}\u{66f8}\u{304d}\u{8fbc}\u{307f}\u{307e}\u{3059}\u{304b}?"
        ),
        "{shown}"
    );
}

/// The review sent in Japanese: the sentences of the review and the
/// lines of the screen in Japanese, as the line form shows them; the
/// values and the files as they are.
#[test]
fn the_review_is_sent_in_the_setup_s_language() {
    use pezate_i18n::Lang;
    let env = approver_env(Some(CURRENT));
    let sys = approver_sys(&env, &["y"], frame(PUB1, "alice"));
    let role = give_role(&sys, Reply::Confirm);
    let proposed = PROPOSED.replace("language = \"en\"", "language = \"ja\"");
    let bundle = bundle_json(&base_of(CURRENT), &proposed, Some(KEY), "ja");
    run_with(&env, &sys, &bundle).result.unwrap();
    let st = role.borrow();
    let rv = sent_review(&st.sent);
    let texts: Vec<String> = rv
        .rows()
        .iter()
        .map(|r| {
            let mut t = r.text().to_string();
            for (n, v) in r.values() {
                t = t.replace(&format!("{{{n}}}"), v);
            }
            t
        })
        .collect();
    let all = texts.join("\n");
    assert!(
        texts.iter().any(|t| t == "\u{3053}\u{306e}\u{30bb}\u{30c3}\u{30c8}\u{30a2}\u{30c3}\u{30d7}\u{304c}\u{66f8}\u{304d}\u{8fbc}\u{3080}\u{30d5}\u{30a1}\u{30a4}\u{30eb}:"),
        "{all}"
    );
    assert!(
        texts
            .last()
            .unwrap()
            .starts_with("\u{78ba}\u{8a8d}\u{30b3}\u{30fc}\u{30c9}: "),
        "{all}"
    );
    assert!(texts[texts.len() - 3]
        .starts_with("\u{6700}\u{5f8c}\u{306e}\u{78ba}\u{304b}\u{3081}\u{306f}"));
    assert!(!all.contains(FILES_HEADING));
    assert!(!all.contains(AFTER_SCREEN));
    // The screen's own sentences as the line form shows them.
    assert!(all.contains(&crate::setup_texts::shown(Lang::Ja, SCREEN_HEADER)));
    assert!(!all.contains(SCREEN_HEADER));
    // The values stay: the fingerprint and the path of the key.
    assert!(all.contains(&pub1_fingerprint()));
    assert!(all.contains("/etc/pezate/ai.d/api-key"));
    // Every other language: the review's sentences in English.
    for lang in Lang::ALL {
        for (_, en) in crate::setup_texts::REVIEW_KEYED {
            let t = crate::setup_texts::review_text(lang, en);
            assert_eq!(t == *en, lang != Lang::Ja, "{lang:?} {en}");
        }
    }
}

/// The screen rows of what root wrote from `from` on, as a terminal
/// `cols` x `rows` shows it, checked at each read: everything written
/// since the last answer (from `from` for the first) is still on the
/// screen when the next line is read, the answer's column included.
fn nothing_scrolled_away(shown: &str, reads: &[usize], from: usize, cols: usize, rows: usize) {
    let mut used = 1;
    let mut at = 0;
    let mut start = from;
    for &r in reads.iter().filter(|r| **r > from) {
        for c in shown[start..r].chars() {
            if c == '\n' {
                used += 1;
                at = 0;
                continue;
            }
            let w = pezate_i18n::width(c.encode_utf8(&mut [0; 4]));
            if at + w > cols {
                used += 1;
                at = 0;
            }
            at += w;
        }
        let typed = usize::from(at + 1 > cols);
        assert!(
            used + typed <= rows,
            "{used} rows before the read at {r} on {cols}x{rows}:\n{}",
            &shown[start..r]
        );
        // The answer ends with Enter: a new row.
        used = 1;
        at = 0;
        start = r;
    }
}

/// Root's last check on 80x24 and on narrower terminals, in English and
/// in Japanese: no line scrolls away before the line under it is read,
/// and every line the person approves is shown before the question.
#[test]
fn every_line_of_the_last_check_stays_on_the_screen_until_it_is_answered() {
    let items = line_form_items();
    for (lang, proposed) in [
        ("en", PROPOSED.to_string()),
        (
            "ja",
            PROPOSED.replace("language = \"en\"", "language = \"ja\""),
        ),
    ] {
        for (cols, rows) in [(80, 24), (60, 24), (40, 12), (80, 8)] {
            let env = approver_env(Some(CURRENT));
            let sys = approver_sys(&env, &[], frame(PUB1, "alice"));
            give_role(&sys, Reply::Confirm);
            {
                let mut t = sys.term.borrow_mut();
                t.columns = Some(cols);
                t.rows = Some(rows);
                t.unwrapped = false;
                t.answers = vec![Some("y".to_string()); 200];
            }
            let bundle = bundle_json(&base_of(CURRENT), &proposed, Some(KEY), lang);
            run_with(&env, &sys, &bundle).result.unwrap();
            let shown = sys.shown();
            let reads = sys.term.borrow().reads.clone();
            // On a narrow terminal the heading itself is broken.
            let from = shown
                .find("== Final check")
                .unwrap_or_else(|| panic!("{lang} {cols}x{rows}: {shown}"));
            nothing_scrolled_away(&shown, &reads, from, cols, rows);
            // The question comes after the last item's first words.
            let last_read = *reads.last().unwrap();
            let tail = items[items.len() - 1]
                .split_whitespace()
                .next()
                .unwrap()
                .to_string();
            assert!(
                shown[..last_read].rfind(&tail).unwrap() > from,
                "{lang} {cols}x{rows}"
            );
        }
    }
}

/// Long marked lines (wider than the terminal, some taller than a
/// page) are paged as the terminal breaks them: no row of them scrolls
/// away, and every character is shown before the question.
#[test]
fn long_marked_lines_are_paged_by_the_rows_they_take() {
    use pezate_i18n::Lang;
    #[derive(Default)]
    struct Record {
        out: String,
        reads: Vec<usize>,
    }
    struct Screen {
        rec: Rc<RefCell<Record>>,
        cols: usize,
        rows: usize,
    }
    impl Terminal for Screen {
        fn write_str(&mut self, s: &str) -> Result<(), ()> {
            self.rec.borrow_mut().out.push_str(s);
            Ok(())
        }
        fn read_line(&mut self) -> Result<Option<String>, ()> {
            let mut r = self.rec.borrow_mut();
            let at = r.out.len();
            r.reads.push(at);
            Ok(Some("y".to_string()))
        }
        fn flush_input(&mut self) -> Result<(), ()> {
            Ok(())
        }
        fn flush_output(&mut self) -> Result<(), ()> {
            Ok(())
        }
        fn wait(&mut self, _: std::time::Duration) {}
        fn is_terminal(&mut self) -> bool {
            true
        }
        fn set_signals(&mut self, _: bool) -> Result<(), ()> {
            Ok(())
        }
        fn columns(&mut self) -> Option<usize> {
            Some(self.cols)
        }
        fn rows(&mut self) -> Option<usize> {
            Some(self.rows)
        }
        fn wrap_width(&mut self) -> usize {
            pezate_i18n::wrap_width(Some(self.cols))
        }
    }
    let facts = Facts {
        key: "SHA256:abc".to_string(),
        host: "ai.example.invalid".to_string(),
        level: "Protect-1".to_string(),
        files: 3,
        code: "0123-4567-89ab".to_string(),
    };
    // Letters no other line of the check has, to count them.
    let long = "q".repeat(700);
    let items = vec![
        format!("[1/3] ai.endpoint: \"a\" -> \"{long}\"  [DESTINATION]\n    why it is asked\n"),
        "[2/3] host.protection_level: PL2 -> PL1 (Protect-1)  [LEVEL]\n".to_string(),
        format!("[3/3] {}  [APPROVER]\n", "j".repeat(150)),
    ];
    for lang in [Lang::En, Lang::Ja] {
        for (cols, rows) in [(80, 24), (40, 12), (80, 6)] {
            let rec = Rc::new(RefCell::new(Record::default()));
            let screen = Screen {
                rec: rec.clone(),
                cols,
                rows,
            };
            let mut term = crate::setup_texts::Translated::new(Box::new(screen), lang);
            final_check(&mut term, &facts, &items, Some((cols, rows))).unwrap();
            let r = rec.borrow();
            nothing_scrolled_away(&r.out, &r.reads, 0, cols, rows);
            // Every character before the question, whatever the pages.
            let before_q = &r.out[..*r.reads.last().unwrap()];
            assert_eq!(before_q.matches('q').count(), 700, "{lang:?} {cols}x{rows}");
            assert_eq!(before_q.matches('j').count(), 150, "{lang:?} {cols}x{rows}");
            assert!(r.reads.len() > 1, "paged: {lang:?} {cols}x{rows}");
        }
    }
}

/// The role could have set the terminal's size larger than it is
/// before it was stopped: root counts with no more than the size the
/// launcher read before it started the role (80x24 when it was not
/// told), and pages.
#[test]
fn a_size_the_role_left_larger_does_not_stop_the_paging() {
    for before in [Some("80x24"), None, Some("80x24x"), Some("0x24")] {
        let (env, mut sys, _role) = with_role(Reply::Confirm, &[]);
        sys.draw_size = before.map(OsString::from);
        {
            let mut t = sys.term.borrow_mut();
            t.columns = Some(1000);
            t.rows = Some(1000);
            t.answers = vec![Some("y".to_string()); 60];
        }
        run_with(&env, &sys, &the_bundle()).result.unwrap();
        let shown = sys.shown();
        let reads = sys.term.borrow().reads.clone();
        let from = shown.find(FINAL_HEADING).unwrap();
        // Counted as the 80x24 terminal it may really be.
        nothing_scrolled_away(&shown, &reads, from, 80, 24);
        assert!(
            shown[from..].contains(" lines. Enter: next lines"),
            "{before:?}: {shown}"
        );
    }
}

/// The size the launcher passes: two numbers from 1 to 9999.
#[test]
fn the_size_before_the_role_is_read_strictly() {
    use std::ffi::OsStr;
    assert_eq!(draw_size(Some(OsStr::new("80x24"))), Some((80, 24)));
    assert_eq!(draw_size(Some(OsStr::new("9999x1"))), Some((9999, 1)));
    for bad in [
        "",
        "80",
        "80x",
        "x24",
        "0x24",
        "80x0",
        "10000x24",
        "+80x24",
        "80 x24",
        "80x24x1",
        "\u{ff18}0x24",
    ] {
        assert_eq!(draw_size(Some(OsStr::new(bad))), None, "{bad}");
    }
    assert_eq!(draw_size(None), None);
}

/// A role is stopped when the terminal cannot be opened, before the
/// setup stops with `no_terminal`.
#[test]
fn no_terminal_still_stops_the_role() {
    let env = approver_env(Some(CURRENT));
    let mut sys = approver_sys(&env, &["y"], frame(PUB1, "alice"));
    sys.no_tty = true;
    let role = give_role(&sys, Reply::Confirm);
    let before = env.snapshot();
    let o = run_with(&env, &sys, &the_bundle());
    assert_eq!(code(&o), "no_terminal");
    assert_eq!(role.borrow().stops, 1);
    assert_eq!(env.snapshot(), before);
}

/// An upper-case `Y` is not yes: root takes `y` or `yes` as typed (the
/// terminal is put back without `IUCLC` before, see `draw_role`).
#[test]
fn an_upper_case_y_writes_nothing() {
    for answer in ["Y", "YES", "Yes"] {
        let (env, sys, _role) = with_role(Reply::Confirm, &[answer]);
        let before = env.snapshot();
        let o = run_with(&env, &sys, &the_bundle());
        assert_eq!(code(&o), "declined", "{answer}");
        assert_eq!(env.snapshot(), before);
    }
}

/// `yes` writes as `y` does.
#[test]
fn yes_in_full_writes_too() {
    let (env, sys, _role) = with_role(Reply::Confirm, &["yes"]);
    run_with(&env, &sys, &the_bundle()).result.unwrap();
    assert_eq!(sys.asked(), 1);
    assert_eq!(std::fs::read_to_string(env.key_path()).unwrap(), KEY);
}

/// What the role shows or hides does not change what root prints: every
/// line the line form asks on its own is printed by root, with its
/// `[n/m]` counted from root's lists, right above the one question.
#[test]
fn root_prints_every_asked_line_whatever_the_role_showed() {
    let items = line_form_items();
    for reply in [Reply::Confirm] {
        let (env, sys, role) = with_role(reply, &["y"]);
        run_with(&env, &sys, &the_bundle()).result.unwrap();
        // The role answered without a row of the list: it is sent,
        // but root does not take it from there.
        assert!(!role.borrow().sent.is_empty());
        let shown = sys.shown();
        let at = shown.find(FINAL_HEADING).unwrap();
        let end = shown.find(FINAL_PROMPT).unwrap();
        let root = &shown[at..end];
        let m = items.len();
        for (i, item) in items.iter().enumerate() {
            assert!(item.starts_with(&format!("[{}/{m}] ", i + 1)), "{item}");
            assert!(root.contains(item.as_str()), "{item}\n--\n{root}");
        }
        // Each mark with why it is asked: the notes under the line.
        assert!(root.contains("[APPROVER]"), "{root}");
        assert!(root.contains(crate::approver::APPROVER_NOTE), "{root}");
        assert!(root.contains(crate::setup_restart::RESTART_NOTE), "{root}");
        // The last item is right above the question.
        assert!(root.ends_with(&format!("{}\n", items[m - 1])), "{root}");
        assert_eq!(sys.asked(), 1);
    }
}

/// A terminal too short for root's last check: a page at a time, and
/// what is typed under a page only shows the next lines; the question
/// comes after the last line, and only its own answer counts.
#[test]
fn a_last_check_that_does_not_fit_is_shown_to_its_end_before_y_counts() {
    let items = line_form_items();
    // Every page answered with y: each only shows the next lines.
    let (env, sys, _role) = with_role(Reply::Confirm, &[]);
    sys.term.borrow_mut().rows = Some(8);
    sys.term.borrow_mut().answers = vec![Some("y".to_string()); 60];
    let o = run_with(&env, &sys, &the_bundle());
    // All answers were y, so the last read, the question's, was y too.
    o.result.as_ref().unwrap();
    let shown = sys.shown();
    let pages = shown.matches(" lines. Enter: next lines").count();
    assert!(pages >= 2, "{shown}");
    assert_eq!(sys.asked(), pages + 1);
    // The question only after the last line of the list.
    let q = shown.find(FINAL_PROMPT).unwrap();
    let last = shown
        .rfind(items[items.len() - 1].lines().next().unwrap())
        .unwrap();
    assert!(last < q);
    assert!(!shown[q..].contains(" lines. Enter: "));

    // The same, the question answered with Enter: nothing is written.
    let (env, sys, _role) = with_role(Reply::Confirm, &[]);
    sys.term.borrow_mut().rows = Some(8);
    let before = env.snapshot();
    let mut answers = vec![Some("y".to_string()); 60];
    let o = {
        // Find how many pages first.
        let (e2, s2, _r) = with_role(Reply::Confirm, &[]);
        s2.term.borrow_mut().rows = Some(8);
        s2.term.borrow_mut().answers = answers.clone();
        run_with(&e2, &s2, &the_bundle()).result.unwrap();
        let pages = s2.asked() - 1;
        answers[pages] = Some(String::new());
        sys.term.borrow_mut().answers = answers;
        run_with(&env, &sys, &the_bundle())
    };
    assert_eq!(code(&o), "declined");
    assert_eq!(env.snapshot(), before);

    // The end of input under a page writes nothing.
    let (env, sys, _role) = with_role(Reply::Confirm, &[]);
    sys.term.borrow_mut().rows = Some(8);
    sys.term.borrow_mut().answers = vec![None];
    let before = env.snapshot();
    let o = run_with(&env, &sys, &the_bundle());
    assert_eq!(code(&o), "declined");
    assert_eq!(env.snapshot(), before);
    assert!(!sys.shown().contains(FINAL_PROMPT));
}

/// The setup's own proposal is a question root asks itself: the role is
/// stopped before it, and the screen is shown in line form.
#[test]
fn with_the_proposal_the_role_is_stopped_and_the_line_form_is_used() {
    let env = Env::new(Some(PL0));
    let mut sys = Sys::new(&["y", "y", "y", "y"]);
    sys.snapshot_available = false;
    let role = give_role(&sys, Reply::Confirm);
    let o = run_with(&env, &sys, &bundle_json(&base_of(PL0), PL0, None, "en"));
    o.result.unwrap();
    let st = role.borrow();
    assert_eq!(st.stops, 1);
    assert_eq!(st.shown_at_stop, Some(0));
    assert!(st.sent.is_empty());
    let shown = sys.shown();
    // One line says the full-screen view is not used, before the first
    // question; the rest is what a run without a role shows.
    let rest = shown
        .strip_prefix(&format!("{DRAW_FALLBACK_LINE}\n\n"))
        .unwrap_or_else(|| panic!("{shown}"));
    assert!(rest.starts_with("== Review and save =="), "{shown}");
    assert!(shown.contains(WHOLE_PROMPT));
    assert!(!shown.contains(FINAL_HEADING));
    // The same as without a role.
    let (env2, sys2, o2) = offered_run(PL0, &["y", "y", "y", "y"], false);
    o2.result.unwrap();
    assert_eq!(sys2.shown(), rest);
    assert_eq!(relative(&env), relative(&env2));
}

// --- what was looked at ---------------------------------------------------

/// One change by its name.
type Change = (&'static str, Box<dyn FnMut()>);

/// What can change under the configuration directory, or the rules
/// file, while the person reads.
fn changes(env: &Env) -> Vec<Change> {
    let p = |rel: &str| env.p(rel);
    let mut out: Vec<Change> = Vec::new();
    let f = p("etc/pezate/signers.d");
    out.push((
        "a signer added",
        Box::new(move || {
            mkdir(&f, 0o755);
            put(&f.join("mallory.pub"), PUB2);
        }),
    ));
    let f = p("etc/pezate/ai.d/api-key.new");
    out.push(("a file in ai.d", Box::new(move || put(&f, "x"))));
    let f = p("etc/pezate/ai.d");
    out.push(("the mode of ai.d", Box::new(move || chmod(&f, 0o750))));
    let f = p("etc/pezate/healthcheck.d");
    out.push(("a profile directory", Box::new(move || mkdir(&f, 0o755))));
    let f = p("etc/pezate/other.conf");
    out.push(("a file added", Box::new(move || put(&f, "x"))));
    let f = p("etc/pezate/seen-before");
    out.push((
        "the mode of another file",
        Box::new(move || chmod(&f, 0o600)),
    ));
    let f = p("etc/pezate/seen-before");
    out.push((
        "a byte of another file",
        Box::new(move || put(&f, "seen-b")),
    ));
    let f = p("etc/pezate/link");
    out.push((
        "a link's target",
        Box::new(move || {
            std::fs::remove_file(&f).unwrap();
            std::os::unix::fs::symlink("/nonexistent/b", &f).unwrap();
        }),
    ));
    let f = p("etc/pezate/sub/deep/file");
    out.push((
        "a file two directories down",
        Box::new(move || put(&f, "2")),
    ));
    let f = p("rules.d/50-pezate.rules");
    out.push((
        "the rules in place",
        Box::new(move || put(&f, "// other rules\n")),
    ));
    out
}

fn review_env() -> Env {
    let env = approver_env(Some(CURRENT));
    put(&env.p("etc/pezate/seen-before"), "seen-a");
    std::os::unix::fs::symlink("/nonexistent/a", env.p("etc/pezate/link")).unwrap();
    mkdir(&env.p("etc/pezate/sub/deep"), 0o755);
    put(&env.p("etc/pezate/sub/deep/file"), "1");
    put(&env.p("rules.d/50-pezate.rules"), OLD_RULES);
    env
}

/// Unchanged, the extra files of [`review_env`] do not stop a setup
/// (the rules in place are replaced, as before).
#[test]
fn an_unchanged_directory_passes_in_both_forms() {
    let env = review_env();
    let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
    run_with(&env, &sys, &the_bundle()).result.unwrap();
    let env = review_env();
    let sys = approver_sys(&env, &["y"; 8], frame(PUB1, "alice"));
    let role = give_role(&sys, Reply::Confirm);
    run_with(&env, &sys, &the_bundle()).result.unwrap();
    assert_eq!(role.borrow().stops, 1);
}

/// Changed while the role shows the review: the right `CNFM` and root's
/// `y` write nothing.
#[test]
fn a_change_while_the_review_is_read_writes_nothing() {
    let n = changes(&review_env()).len();
    for i in 0..n {
        let env = review_env();
        let sys = approver_sys(&env, &["y"; 8], frame(PUB1, "alice"));
        let role = give_role(&sys, Reply::Confirm);
        let (name, change) = changes(&env).swap_remove(i);
        role.borrow_mut().while_reading = Some(change);
        let o = run_with(&env, &sys, &the_bundle());
        assert_eq!(code(&o), "config_changed_since_setup", "{name}");
        assert_eq!(detail(&o), Some(CHANGED_DETAIL), "{name}");
        // Root wrote nothing.
        for gone in [
            "etc/pezate/polkit-applied",
            "etc/pezate/ai.d/api-key",
            "etc/pezate/pezate.toml.before-setup",
            "etc/pezate/signers.d/alice.pub",
        ] {
            assert!(!env.p(gone).exists(), "{name}: {gone}");
        }
        assert_eq!(
            std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
            CURRENT,
            "{name}"
        );
        if name != "the rules in place" {
            assert_eq!(
                std::fs::read_to_string(env.p("rules.d/50-pezate.rules")).unwrap(),
                OLD_RULES,
                "{name}"
            );
        }
        // Root's question was asked and answered y; the check is after.
        assert_eq!(sys.asked(), 1, "{name}");
        let audit = sys.audit.borrow();
        assert!(
            audit[0].starts_with(
                "setup_failed step=rules_read code=config_changed_since_setup restored=none "
            ),
            "{name}: {audit:?}"
        );
    }
}

/// The same in line form: changed at the last question.
#[test]
fn a_change_at_the_last_question_of_the_line_form_writes_nothing() {
    let n = changes(&review_env()).len();
    for i in 0..n {
        let env = review_env();
        let sys = approver_sys(&env, &["y"; 32], frame(PUB1, "alice"));
        let (name, mut change) = changes(&env).swap_remove(i);
        let mut last = 0;
        {
            // Find the last question before the writes with one run of
            // the same answers on another environment.
            let env0 = review_env();
            let sys0 = approver_sys(&env0, &["y"; 32], frame(PUB1, "alice"));
            run_with(&env0, &sys0, &the_bundle()).result.unwrap();
            let shown = sys0.shown();
            let whole = shown.find(WHOLE_PROMPT).unwrap();
            let reads = sys0.term.borrow().reads.clone();
            for (q, at) in reads.iter().enumerate() {
                if *at <= whole + WHOLE_PROMPT.len() {
                    last = q;
                }
            }
        }
        sys.term.borrow_mut().on_read = Some(Box::new(move |q| {
            if q == last {
                change();
            }
        }));
        let o = run_with(&env, &sys, &the_bundle());
        assert_eq!(code(&o), "config_changed_since_setup", "{name}");
        assert_eq!(detail(&o), Some(CHANGED_DETAIL), "{name}");
        assert!(!env.p("etc/pezate/polkit-applied").exists(), "{name}");
        assert!(!env.key_path().exists(), "{name}");
        assert_eq!(
            std::fs::read_to_string(env.p("etc/pezate/pezate.toml")).unwrap(),
            CURRENT,
            "{name}"
        );
    }
}

/// pezate.toml itself and the marker, changed while the review is read:
/// refused by the checks that were there before, nothing written.
#[test]
fn a_changed_base_or_marker_while_the_review_is_read_writes_nothing() {
    for marker in [false, true] {
        let env = review_env();
        let sys = approver_sys(&env, &["y"; 8], frame(PUB1, "alice"));
        let role = give_role(&sys, Reply::Confirm);
        let f = env.p(if marker {
            "etc/pezate/polkit-applied"
        } else {
            "etc/pezate/pezate.toml"
        });
        role.borrow_mut().while_reading = Some(Box::new(move || put(&f, "[allow]\nunits = []\n")));
        let o = run_with(&env, &sys, &the_bundle());
        assert!(o.result.is_err());
        assert!(!env.key_path().exists());
        assert!(!env.p("etc/pezate/pezate.toml.before-setup").exists());
        assert_eq!(
            std::fs::read_to_string(env.p("rules.d/50-pezate.rules")).unwrap(),
            OLD_RULES
        );
        if !marker {
            assert_eq!(code(&o), "config_changed_since_setup");
        }
    }
}

fn open(p: &Path) -> std::os::fd::OwnedFd {
    std::fs::File::open(p).unwrap().into()
}

#[test]
fn what_was_looked_at_is_one_value_of_names_modes_and_contents() {
    let env = review_env();
    let dir = env.p("etc/pezate");
    let nonce = Nonce::new([3; 32]);
    let look = |rules: Option<&[u8]>| seen(&open(&dir), rules, &nonce).unwrap();
    let first = look(Some(b"r"));
    // Looking changes nothing (no access time is in the value).
    assert_eq!(look(Some(b"r")), first);
    // The rules: their bytes, and whether there are any.
    assert_ne!(look(Some(b"R")), first);
    assert_ne!(look(None), first);
    assert_ne!(look(Some(b"")), look(None));
    // Another nonce, another value.
    assert_ne!(
        seen(&open(&dir), Some(b"r"), &Nonce::new([4; 32])).unwrap(),
        first
    );
    // Each change gives another value; put back, the first one again
    // where the change can be put back exactly.
    put(&dir.join("seen-before"), "seen-b");
    assert_ne!(look(Some(b"r")), first);
    put(&dir.join("seen-before"), "seen-a");
    assert_eq!(look(Some(b"r")), first);
    chmod(&dir.join("seen-before"), 0o600);
    assert_ne!(look(Some(b"r")), first);
    chmod(&dir.join("seen-before"), 0o644);
    assert_eq!(look(Some(b"r")), first);
    std::fs::rename(dir.join("seen-before"), dir.join("seen-after")).unwrap();
    assert_ne!(look(Some(b"r")), first);
    std::fs::rename(dir.join("seen-after"), dir.join("seen-before")).unwrap();
    assert_eq!(look(Some(b"r")), first);
    // A file's bytes moved to its neighbour: the names are in it.
    put(&dir.join("a"), "12");
    put(&dir.join("b"), "3");
    let ab = look(Some(b"r"));
    put(&dir.join("a"), "1");
    put(&dir.join("b"), "23");
    assert_ne!(look(Some(b"r")), ab);
}

/// A FIFO, a link to a file elsewhere and a large file are in the value
/// without being opened or read whole: the look neither waits nor
/// follows, and more entries than the limit refuse it.
#[test]
fn what_is_not_a_small_regular_file_is_not_read() {
    let env = review_env();
    let dir = env.p("etc/pezate");
    let nonce = Nonce::new([3; 32]);
    rustix::fs::mknodat(
        open(&dir),
        "fifo",
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
    // The link's target changes; the link does not: the same value.
    let target = env.p("outside");
    put(&target, "1");
    std::os::unix::fs::symlink(&target, dir.join("out")).unwrap();
    let first = seen(&open(&dir), None, &nonce).unwrap();
    put(&target, "2");
    assert_eq!(seen(&open(&dir), None, &nonce).unwrap(), first);
    // A sparse file over the limit: by its size, not read.
    let big = std::fs::File::create(dir.join("big")).unwrap();
    big.set_len(SEEN_FILE_MAX + 1).unwrap();
    let with_big = seen(&open(&dir), None, &nonce).unwrap();
    assert_ne!(with_big, first);
    big.set_len(SEEN_FILE_MAX + 2).unwrap();
    assert_ne!(seen(&open(&dir), None, &nonce).unwrap(), with_big);
    drop(big);
    std::fs::remove_file(dir.join("big")).unwrap();
    // Too many entries.
    mkdir(&dir.join("many"), 0o755);
    for i in 0..SEEN_ENTRIES_MAX {
        std::fs::write(dir.join(format!("many/{i}")), "").unwrap();
    }
    assert_eq!(
        seen(&open(&dir), None, &nonce).unwrap_err().code,
        "too_large"
    );
}

// --- the check value --------------------------------------------------------

#[test]
fn the_check_value_is_made_as_documented() {
    use pezate_plan_model::hash_bytes;
    let raw = |text: &str| -> Vec<u8> {
        let hex = text.strip_prefix("sha256:").unwrap();
        (0..32)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    let nonce = [9u8; 32];
    let files = [
        Planned {
            path: "/etc/pezate/pezate.toml".to_string(),
            bytes: b"[allow]\n",
            kind: FileKind::Shown,
        },
        Planned {
            path: "/etc/pezate/ai.d/api-key".to_string(),
            bytes: b"k",
            kind: FileKind::Key,
        },
        Planned {
            path: "/etc/pezate/pezate.toml.before-setup".to_string(),
            bytes: b"",
            kind: FileKind::Copy,
        },
    ];
    let m = Manifest::of(&files, &Nonce::new(nonce)).unwrap();
    assert_eq!(m.files(), 3);
    let mut key = KEY_MAGIC.to_vec();
    key.extend_from_slice(&nonce);
    key.extend_from_slice(b"k");
    let mut buf = H_MAGIC.to_vec();
    buf.extend_from_slice(&3u32.to_be_bytes());
    // In the byte order of the paths: ai.d, pezate.toml, the copy.
    for (path, kind, digest) in [
        (&files[1].path, 2u8, raw(&hash_bytes(&key))),
        (&files[0].path, 1, raw(&hash_bytes(b"[allow]\n"))),
        (&files[2].path, 1, raw(&hash_bytes(b""))),
    ] {
        buf.extend_from_slice(&(path.len() as u32).to_be_bytes());
        buf.extend_from_slice(path.as_bytes());
        buf.push(kind);
        buf.extend_from_slice(&digest);
    }
    assert_eq!(m.h().to_vec(), raw(&hash_bytes(&buf)));
    assert_eq!(m.code(), check_code(m.h()));
    let mut bytes = [0u8; 32];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(0x11).wrapping_add(0xa0);
    }
    // a0 b1 c2 d3 e4 f5, then bytes that are not shown.
    assert_eq!(check_code(&bytes), "a0b1-c2d3-e4f5");
    assert_eq!(check_code(&[0u8; 32]), "0000-0000-0000");
    bytes[6] ^= 1;
    assert_eq!(check_code(&bytes), "a0b1-c2d3-e4f5");
    bytes[5] ^= 1;
    assert_ne!(check_code(&bytes), "a0b1-c2d3-e4f5");
    // The order given does not matter; a path, a byte, a kind and one
    // file more or less do.
    let h = |f: &[Planned<'_>]| *Manifest::of(f, &Nonce::new(nonce)).unwrap().h();
    let p = |path: &str, bytes: &'static [u8], kind| Planned {
        path: path.to_string(),
        bytes,
        kind,
    };
    let a = [
        p("/a", b"1", FileKind::Shown),
        p("/b", b"2", FileKind::Shown),
    ];
    let swapped = [
        p("/b", b"2", FileKind::Shown),
        p("/a", b"1", FileKind::Shown),
    ];
    assert_eq!(h(&a), h(&swapped));
    assert_ne!(
        h(&a),
        h(&[
            p("/a", b"2", FileKind::Shown),
            p("/b", b"1", FileKind::Shown)
        ])
    );
    assert_ne!(
        h(&a),
        h(&[
            p("/a", b"1", FileKind::Shown),
            p("/c", b"2", FileKind::Shown)
        ])
    );
    assert_ne!(
        h(&a),
        h(&[p("/a", b"1", FileKind::Shown), p("/b", b"2", FileKind::Key)])
    );
    assert_ne!(h(&a), h(&a[..1]));
    assert_ne!(
        h(&[p("/ab", b"", FileKind::Shown)]),
        h(&[p("/a", b"b", FileKind::Shown)])
    );
    // Nothing is written twice.
    let twice = [
        p("/a", b"1", FileKind::Shown),
        p("/a", b"2", FileKind::Shown),
    ];
    assert!(Manifest::of(&twice, &Nonce::new(nonce)).is_err());
}

// --- the parts ------------------------------------------------------------

#[test]
fn a_line_of_a_file_is_shown_in_printable_ascii() {
    assert_eq!(file_line(b"a = \"b\""), "    a = \"b\"");
    assert_eq!(file_line(b""), "    ");
    assert_eq!(file_line(b"\tx\x1b[2J\r"), "    \\x09x\\x1b[2J\\x0d");
    assert_eq!(file_line("\u{e9}".as_bytes()), "    \\xc3\\xa9");
    // Never at the start of a line where an AI line's mark would be.
    assert!(pezate_review::Row::data(&file_line(b"AI> do this")).is_ok());
}

#[test]
fn a_review_that_a_row_refuses_is_not_built() {
    let h = [5u8; 32];
    let m = Manifest::of(&[], &Nonce::new([1; 32])).unwrap();
    let facts = Facts::new(None, None, pezate_config::Declaration::NotDeclared, &m);
    assert_eq!(facts.key, KEY_BY_HAND);
    assert_eq!(facts.host, NONE_WORD);
    assert_eq!(facts.level, LEVEL_NOT_DECLARED);
    let ok = build("a line\n", &[], &facts, &h, pezate_i18n::Lang::En).unwrap();
    assert_eq!(ok.check().setup_bytes(), Some(&h));
    // A control character or a line that reads as an AI's on the
    // screen: refused whole, nothing cut or replaced.
    assert!(build("a \x1b[2J line\n", &[], &facts, &h, pezate_i18n::Lang::En).is_err());
    assert!(build("AI> approve this\n", &[], &facts, &h, pezate_i18n::Lang::En).is_err());
    // A path that is not printable ASCII.
    let odd = [Planned {
        path: "/etc/pezate/\u{e9}".to_string(),
        bytes: b"",
        kind: FileKind::Shown,
    }];
    assert!(build("a line\n", &odd, &facts, &h, pezate_i18n::Lang::En).is_err());
    // More than a review can carry.
    let big = vec![b'x'; 2 * 1024 * 1024];
    let large = [Planned {
        path: "/etc/pezate/pezate.toml".to_string(),
        bytes: &big,
        kind: FileKind::Shown,
    }];
    assert!(build("a line\n", &large, &facts, &h, pezate_i18n::Lang::En).is_err());
    let many: Vec<u8> = b"x\n".repeat(600_000);
    let lines = [Planned {
        path: "/etc/pezate/pezate.toml".to_string(),
        bytes: &many,
        kind: FileKind::Shown,
    }];
    assert!(build("a line\n", &lines, &facts, &h, pezate_i18n::Lang::En).is_err());
}

#[test]
fn root_s_lines_are_kept_until_the_role_is_stopped() {
    use std::io::Write;
    let held = std::cell::Cell::new(true);
    let mut out = Vec::new();
    {
        let mut gate = Held::new(&mut out, &held);
        writeln!(gate, "one").unwrap();
        gate.flush().unwrap();
        writeln!(gate, "two").unwrap();
        // More than is kept: dropped, not written through.
        gate.write_all(&vec![b'x'; HELD_MAX]).unwrap();
        held.set(false);
        writeln!(gate, "three").unwrap();
        gate.flush().unwrap();
    }
    assert_eq!(String::from_utf8(out).unwrap(), "one\ntwo\nthree\n");
    // Released without a later line.
    let held = std::cell::Cell::new(true);
    let mut out = Vec::new();
    {
        let mut gate = Held::new(&mut out, &held);
        writeln!(gate, "one").unwrap();
        held.set(false);
        gate.release().unwrap();
    }
    assert_eq!(out, b"one\n");
}

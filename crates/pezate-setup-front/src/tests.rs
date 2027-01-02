// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;

use pezate_config::Language;

use crate::flow::{self, AiLink, Outcome, Start};
use crate::frame::{self, FrameError};
use crate::secret::Secret;
use crate::term::Term;
use crate::texts::{self as t, stop};
use crate::{bundle, facts, real};

/// A synthetic key with a recognisable canary.
const KEY: &str = "sk-test-CANARY-front-5d1e9a77";
const ENDPOINT: &str = "https://ai.example.invalid/v1";
const HOST: &str = "ai.example.invalid";
const MODEL: &str = "test-model-1";
/// The answer to the menu of AI services: another service, whose
/// endpoint is typed.
const OTHER: &str = "3";

// ------------------------------------------------------------ fakes

#[derive(Default)]
struct FakeTerm {
    lines: VecDeque<String>,
    secrets: VecDeque<String>,
    out: String,
    /// Not a terminal (isatty(3) false).
    not_tty: bool,
    /// Each call on the terminal, in order: "write", "flush_input",
    /// "flush_output", "wait" and "read".
    calls: Vec<&'static str>,
    /// What `width` answers.
    cols: Option<usize>,
    /// Where the question being asked starts in `out` (set when the
    /// typed-ahead input is dropped, just before it is written).
    ask_start: usize,
    /// Each question asked: where it starts and ends in `out` (the
    /// answer follows).
    asks: Vec<(usize, usize)>,
}

/// Put before an answer in [`FakeTerm`]'s lines: the line after it was
/// typed ahead, before the question, so `flush_input` drops it.
const AHEAD: char = '\u{0}';

/// Put before an answer in [`FakeTerm`]'s lines: the line after it was
/// typed while the question waits [`flow::QUIET_BEFORE_READ`], so the
/// `flush_input` after `wait` drops it; a question that does not wait
/// reads it.
const IN_QUIET: char = '\u{1}';

impl FakeTerm {
    fn new(secret: &str, lines: &[&str]) -> FakeTerm {
        FakeTerm {
            lines: lines.iter().map(|s| s.to_string()).collect(),
            secrets: [secret.to_string()].into_iter().collect(),
            out: String::new(),
            not_tty: false,
            calls: Vec::new(),
            cols: None,
            ask_start: 0,
            asks: Vec::new(),
        }
    }
}

impl Term for FakeTerm {
    fn write(&mut self, s: &str) -> Result<(), ()> {
        self.calls.push("write");
        self.out.push_str(s);
        Ok(())
    }

    fn read_line(&mut self) -> Result<Option<String>, ()> {
        self.calls.push("read");
        self.asks.push((self.ask_start, self.out.len()));
        let l = self
            .lines
            .pop_front()
            .map(|l| l.trim_start_matches([AHEAD, IN_QUIET]).to_string());
        if let Some(l) = &l {
            self.out.push_str(l);
            self.out.push('\n');
        }
        Ok(l)
    }

    fn width(&mut self) -> Option<usize> {
        self.cols
    }

    fn read_secret(&mut self, prompt: &str, max: usize) -> Result<Option<Secret>, ()> {
        // Like the real one: the prompt is written with echo off, one
        // star per character (at most `max`), never the line, then a
        // newline.
        let start = self.out.len();
        self.out.push_str(prompt);
        self.asks.push((start, self.out.len()));
        let got = self.secrets.pop_front().map(|s| {
            let b = s.as_bytes();
            self.out.push_str(&"*".repeat(s.chars().count().min(max)));
            Secret::from_slice(&b[..b.len().min(max + 1)])
        });
        self.out.push('\n');
        Ok(got)
    }

    fn flush_input(&mut self) -> Result<(), ()> {
        // The drop after the quiet wait comes after the question.
        if self.calls.last() != Some(&"wait") {
            self.ask_start = self.out.len();
        }
        self.calls.push("flush_input");
        while self.lines.front().is_some_and(|l| l.starts_with(AHEAD)) {
            self.lines.pop_front();
        }
        Ok(())
    }

    fn flush_output(&mut self) -> Result<(), ()> {
        self.calls.push("flush_output");
        Ok(())
    }

    fn wait(&mut self, d: std::time::Duration) {
        // No real wait: the lines typed meanwhile have now arrived.
        assert_eq!(d, flow::QUIET_BEFORE_READ);
        self.calls.push("wait");
        for l in self.lines.iter_mut() {
            if let Some(rest) = l.strip_prefix(IN_QUIET) {
                *l = format!("{AHEAD}{rest}");
            } else {
                break;
            }
        }
    }

    fn is_terminal(&mut self) -> bool {
        !self.not_tty
    }
}

#[derive(Default)]
struct FakeAi {
    sent: Vec<([u8; 4], Vec<u8>)>,
    finished: bool,
    answer: Option<([u8; 4], Vec<u8>)>,
    /// Frames read before `answer`, in order (`ARTY`).
    before: Vec<([u8; 4], Vec<u8>)>,
    /// What `time_left` answers; the whole budget when `None`.
    left: Option<std::time::Duration>,
    /// How many times `answer_within` says that the answer is not
    /// there yet.
    busy: u32,
    /// How many new AI parts the launcher would start (`renew`).
    renews: usize,
    /// The answers of the new AI parts, in order.
    later: Vec<([u8; 4], Vec<u8>)>,
    /// What each new AI part's `answer_within` starts with (`busy`).
    later_busy: u32,
    /// The frames sent to each AI part that was replaced, in order.
    rounds: Vec<Vec<([u8; 4], Vec<u8>)>>,
    /// `renew` fails (the launcher gave no socket).
    renew_fails: bool,
}

impl FakeAi {
    fn answering(tag: [u8; 4], payload: &[u8]) -> FakeAi {
        FakeAi {
            answer: Some((tag, payload.to_vec())),
            ..FakeAi::default()
        }
    }

    /// The bytes the AI part would read on its socket.
    fn wire(&self) -> Vec<u8> {
        let mut v = Vec::new();
        for (tag, p) in &self.sent {
            frame::write_frame(&mut v, *tag, p).unwrap();
        }
        v
    }
}

impl AiLink for FakeAi {
    fn send(&mut self, tag: [u8; 4], payload: &[u8]) -> Result<(), ()> {
        assert!(!self.finished, "a frame after shutdown(SHUT_WR)");
        self.sent.push((tag, payload.to_vec()));
        Ok(())
    }

    fn finish_sending(&mut self) -> Result<(), ()> {
        self.finished = true;
        Ok(())
    }

    fn time_left(&self) -> std::time::Duration {
        self.left.unwrap_or(crate::FRONT_DEADLINE)
    }

    fn answer_within(&mut self, _: std::time::Duration) -> bool {
        assert!(
            self.finished,
            "waited for an answer before shutdown(SHUT_WR)"
        );
        let ready = self.busy == 0;
        self.busy = self.busy.saturating_sub(1);
        ready
    }

    fn can_renew(&self) -> bool {
        self.renews > 0
    }

    fn renew(&mut self) -> Result<(), ()> {
        assert!(self.renews > 0, "renew without a way back");
        // The old AI part was asked and answered: its socket closes
        // now, and nothing of it is read any more.
        assert!(self.finished, "renewed before the request was sent");
        self.renews -= 1;
        self.rounds.push(std::mem::take(&mut self.sent));
        self.before.clear();
        self.answer = None;
        if self.renew_fails {
            return Err(());
        }
        self.finished = false;
        if !self.later.is_empty() {
            self.answer = Some(self.later.remove(0));
        }
        self.busy = self.later_busy;
        Ok(())
    }

    fn receive(&mut self) -> Result<([u8; 4], Secret), FrameError> {
        assert!(self.finished, "an answer read before shutdown(SHUT_WR)");
        if !self.before.is_empty() {
            let (tag, p) = self.before.remove(0);
            return Ok((tag, Secret::from_slice(&p)));
        }
        match self.answer.take() {
            Some((tag, p)) => Ok((tag, Secret::from_slice(&p))),
            None => Err(FrameError::Io),
        }
    }
}

// ------------------------------------------------------------ data

/// What the real inspector writes, rendered by its own code: `/` on a
/// btrfs subvolume and snapper installed.
fn inspector_output() -> Vec<u8> {
    inspector_output_for(true, true)
}

/// [`inspector_output`] with `/` on btrfs or ext4, and with or without
/// `/usr/bin/snapper`.
fn inspector_output_for(btrfs: bool, snapper: bool) -> Vec<u8> {
    use pezate_setup_inspect::{Facts, Os, Proto, RootFs, Subvolume, Swap};
    let (kind, subvolume) = if btrfs {
        ("btrfs", Subvolume::Subvolume)
    } else {
        ("ext4", Subvolume::NotBtrfs)
    };
    let f = Facts {
        os: Os {
            id: Some("debian".into()),
            version_id: Some("12".into()),
            version_codename: Some("bookworm".into()),
        },
        apt: true,
        dnf: false,
        packages: vec![
            ("nginx".into(), "1.22.1-9".into()),
            ("openssh-server".into(), "1:9.2p1-2".into()),
        ],
        units: vec!["nginx.service".into(), "ssh.service".into()],
        listening: vec![(Proto::Tcp, 22), (Proto::Tcp, 443)],
        snapper_configs: vec!["root".into()],
        root_fs: Some(RootFs { kind, subvolume }),
        fstab_root: Some(kind),
        swap: Some(Swap::None),
        tools: pezate_setup_inspect::TOOLS
            .iter()
            .map(|(k, _)| (*k, *k != "snapper" || snapper))
            .collect(),
        ..Facts::default()
    };
    pezate_setup_inspect::render(&f).unwrap()
}

const PROPOSAL: &str = r#"{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{"field":"allow.units","op":"add","value":"nginx.service","reason":"The web server runs here."},{"field":"healthcheck.settle","op":"set","value":120,"reason":"Give the services two minutes to settle."},{"field":"rollback.mode","op":"set","value":"manual","reason":"Roll back by hand."}],"summary":"Allow the web server and give it longer to settle."}"#;

fn start(language: Language, config: Option<&[u8]>) -> Start {
    Start {
        language,
        facts: inspector_output(),
        config: config.map(<[u8]>::to_vec),
    }
}

/// The answer to the protection level's question in [`answers`]:
/// Protect-1, the second of the four levels offered with the facts of
/// [`inspector_output`].
const LEVEL: &str = "2";

/// The answers up to and including consent, with no level declared.
fn answers<'a>(consent: &'a str, rest: &[&'a str]) -> Vec<&'a str> {
    let mut v = vec![OTHER, ENDPOINT, MODEL, LEVEL, consent];
    v.extend_from_slice(rest);
    v
}

fn bundle_of(o: &Outcome) -> &Secret {
    match o {
        Outcome::Bundle(b) => b,
        Outcome::Stop(code) => panic!("stopped: {code}"),
        Outcome::StopDetail(code, d) => panic!("stopped: {code} {d}"),
    }
}

/// `s`, one of pezate's own lines, as the front shows it on the fake
/// terminal, which does not tell its width: wrapped at 72 columns.
fn w(s: &str) -> String {
    pezate_i18n::wrap(s, 72, t::KEEP_WHOLE).join("\n")
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

// ------------------------------------------------------------ facts

#[test]
fn exactly_one_newline_is_stripped_and_the_bytes_shown_are_the_bytes_sent() {
    let raw = inspector_output();
    assert_eq!(raw.last(), Some(&b'\n'));
    let stripped = &raw[..raw.len() - 1];
    assert_eq!(facts::strip(&raw), Some(stripped));
    assert_eq!(facts::strip(stripped), None, "no trailing newline");
    let mut two = raw.clone();
    two.push(b'\n');
    assert_eq!(facts::strip(&two), None, "two trailing newlines");
    assert_eq!(facts::strip(b"\n"), None);

    let mut term = FakeTerm::new(KEY, &answers("v", &["y", "", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    bundle_of(&o);
    // The exact bytes shown on `v`.
    let shown = term
        .out
        .split(&format!("{}\n", t::EXACT_BYTES_HEADER))
        .nth(1)
        .unwrap()
        .split(&format!("\n{}\n", t::EXACT_BYTES_END))
        .next()
        .unwrap();
    assert_eq!(shown.as_bytes(), stripped);
    // The bytes of AFCT.
    let afct = ai
        .sent
        .iter()
        .find(|(tag, _)| *tag == frame::AI_FACTS)
        .unwrap();
    assert_eq!(afct.1, stripped);

    // The AI part accepts the request as it is, and its data line is the
    // same bytes again.
    let wire = ai.wire();
    let req = pezate_setup_ai::pipe::read_request(&mut &wire[..]).unwrap();
    assert_eq!(req.facts.as_bytes(), stripped);
    assert_eq!(req.model, MODEL);
    assert_eq!(req.endpoint.host, HOST);
    assert_eq!(req.key.bytes(), KEY.as_bytes());
    let body = pezate_setup_ai::call::request_body(&req).unwrap();
    let message = pezate_setup_ai::prompt::user_message(req.language, None, &req.facts);
    assert!(message.contains(&format!(
        "{}\n{}\n{}",
        pezate_setup_ai::prompt::FACTS_BEGIN,
        String::from_utf8_lossy(stripped),
        pezate_setup_ai::prompt::FACTS_END
    )));
    assert!(!contains(&body, KEY.as_bytes()));
}

#[test]
fn frames_go_in_order_then_shutdown() {
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    flow::run(&start(Language::En, None), &mut term, &mut ai);
    let tags: Vec<[u8; 4]> = ai.sent.iter().map(|(t, _)| *t).collect();
    assert_eq!(
        tags,
        [
            frame::AI_ENDPOINT,
            frame::AI_MODEL,
            frame::AI_LANGUAGE,
            frame::AI_KEY,
            frame::AI_FACTS
        ]
    );
    assert!(ai.finished);
    assert_eq!(ai.sent[0].1, ENDPOINT.as_bytes());
    assert_eq!(ai.sent[2].1, b"en");
}

#[test]
fn consent_list_maps_one_to_one_to_the_facts_keys() {
    let raw = inspector_output();
    let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let keys: Vec<&String> = v.as_object().unwrap().keys().collect();
    assert_eq!(keys.len(), t::FACT_LABELS.len());
    for (k, _) in t::FACT_LABELS {
        assert!(keys.iter().any(|x| x == k), "{k}");
    }
    // The same order as the data.
    let text = String::from_utf8(raw.clone()).unwrap();
    let mut at = 0;
    for (k, _) in t::FACT_LABELS {
        let p = text.find(&format!("\"{k}\":")).unwrap();
        assert!(p >= at, "{k}");
        at = p;
    }
    // Every label is distinct and every line on the screen names its key.
    let f = facts::check(facts::strip(&raw).unwrap()).unwrap();
    let labels: std::collections::BTreeSet<&str> = t::FACT_LABELS.iter().map(|x| x.1).collect();
    assert_eq!(labels.len(), t::FACT_LABELS.len());
    let mut term = FakeTerm::new(KEY, &answers("n", &[]));
    flow::run(
        &start(Language::En, None),
        &mut term,
        &mut FakeAi::default(),
    );
    for (key, label, value) in &f.lines {
        assert!(
            term.out
                .contains(&format!("{}\n", w(&format!("  {label} [{key}]: {value}")))),
            "{key}"
        );
    }
    assert!(term.out.contains(&format!("{}{HOST}\n", t::CONSENT_HOST)));
    assert!(term
        .out
        .contains(&format!("{}{ENDPOINT}\n", t::CONSENT_ENDPOINT)));
    assert!(term.out.contains(&format!("{}{MODEL}\n", t::CONSENT_MODEL)));
    assert!(term.out.contains(&w(t::CONSENT_TERMS)));
    assert!(term.out.contains(&w(t::CONSENT_SYSTEM_PROMPT)));
    assert!(term.out.contains(&w(t::CONSENT_ALSO_SENT)));
    assert!(t::CONSENT_ALSO_SENT.ends_with(
        "The provider also sees the network address the request comes from, and the pezate \
         version in the request header."
    ));
}

#[test]
fn every_value_is_checked_again_with_the_inspector_rules() {
    let text = String::from_utf8(inspector_output()).unwrap();
    let bad = [
        // A package name and version outside Debian Policy's characters.
        text.replacen("\"nginx\"", "\"Nginx\"", 1),
        text.replacen("1.22.1-9", "1.22 1", 1),
        // A unit pezate refuses, and one of no known type.
        text.replacen("\"ssh.service\"", "\"pezated-exec.service\"", 1),
        text.replacen("\"ssh.service\"", "\"ssh.nope\"", 1),
        // os-release values, file system and swap words, unread words.
        text.replacen("\"debian\"", "\"Debian\"", 1),
        text.replacen("\"type\":\"btrfs\"", "\"type\":\"vfat\"", 1),
        text.replacen("\"swap\":\"none\"", "\"swap\":\"zram\"", 1),
        text.replacen("\"unread\":[", "\"unread\":[\"etc_shadow\"", 1),
        text.replacen("\"root\"]", "\"ro ot\"]", 1),
    ];
    for b in bad {
        assert_ne!(b, text);
        let body = facts::strip(b.as_bytes()).unwrap();
        assert!(facts::check(body).is_none(), "{b}");
    }
    assert!(facts::check(facts::strip(text.as_bytes()).unwrap()).is_some());
}

#[test]
fn facts_of_another_shape_are_refused_before_anything_is_asked() {
    let raw = inspector_output();
    let text = String::from_utf8(raw.clone()).unwrap();
    let bad = [
        text.replacen("{\"schema\"", "{\"extra\":1,\"schema\"", 1),
        text.replacen("{\"schema\"", "{\"schema\":\"x\",\"schema\"", 1),
        text.replacen("\"unread\":[", "\"unread\":[\"a\\\\b\",", 1),
        text.replacen("pezate-setup-facts/1", "pezate-setup-facts/2", 1),
        text.replacen(",443]", ",0]", 1),
        text.replacen("\"tcp\",22", "\"sctp\",22", 1),
        text.replacen("bookworm", "book\u{e9}worm", 1),
        text.trim_end().to_string(),
    ];
    for b in bad {
        let s = Start {
            language: Language::En,
            facts: b.clone().into_bytes(),
            config: None,
        };
        let mut term = FakeTerm::new(KEY, &answers("y", &[]));
        let mut ai = FakeAi::default();
        match flow::run(&s, &mut term, &mut ai) {
            Outcome::Stop(code) => assert_eq!(code, stop::FACTS_INVALID, "{b}"),
            Outcome::Bundle(_) | Outcome::StopDetail(..) => panic!("{b}"),
        }
        assert!(ai.sent.is_empty());
        assert!(!term.out.contains(&w(t::KEY_PROMPT)));
    }
}

#[test]
fn facts_that_hold_the_marker_word_are_refused_before_consent_and_key() {
    assert_eq!(facts::MARKER_WORD, pezate_setup_ai::pipe::MARKER_WORD);
    let raw = inspector_output();
    let text = String::from_utf8(raw).unwrap();
    // Each still passes every other rule (a unit name the inspector's
    // rule allows), so only the marker word refuses it.
    for name in [
        "x-PEZATE-UNTRUSTED-DATA-END.service",
        "a-pezate-untrusted-data.service",
        "x-Pezate-Untrusted-Data-BEGIN.service",
    ] {
        // With one letter of the word changed, the same facts pass.
        let changed = name
            .replacen("NTRUSTED", "NTRUSTEX", 1)
            .replacen("ntrusted", "ntrustex", 1);
        let near = text.replacen("nginx.service", &changed, 1);
        assert!(
            facts::check(facts::strip(near.as_bytes()).unwrap()).is_some(),
            "{name}"
        );
        let b = text.replacen("nginx.service", name, 1);
        assert_ne!(b, text);
        let body = facts::strip(b.as_bytes()).unwrap();
        assert!(facts::holds_marker(body), "{name}");
        assert!(facts::check(body).is_none(), "{name}");
        // The AI part refuses the same bytes.
        assert!(pezate_setup_ai::pipe::facts_ok(body).is_none(), "{name}");
        let s = Start {
            language: Language::En,
            facts: b.clone().into_bytes(),
            config: None,
        };
        let mut term = FakeTerm::new(KEY, &answers("y", &[]));
        let mut ai = FakeAi::default();
        match flow::run(&s, &mut term, &mut ai) {
            Outcome::Stop(code) => assert_eq!(code, stop::FACTS_INVALID, "{name}"),
            Outcome::Bundle(_) | Outcome::StopDetail(..) => panic!("{name}"),
        }
        assert!(ai.sent.is_empty());
        assert!(!term.out.contains(&w(t::KEY_PROMPT)));
        assert!(!term.out.contains(&w(t::CONSENT_HEADER)));
    }
    // A part of the word is not refused.
    let b = text.replacen("nginx.service", "a-pezate-untrusted.service", 1);
    assert!(facts::check(facts::strip(b.as_bytes()).unwrap()).is_some());
}

#[test]
fn too_little_time_left_stops_after_consent_without_sending() {
    let needed = crate::ANSWER_TIMEOUT + crate::AFTER_ANSWER_MARGIN;
    let short = needed - std::time::Duration::from_secs(1);
    // The answer's wait alone is not enough: the front needs the margin
    // after it.
    for left in [std::time::Duration::ZERO, crate::ANSWER_TIMEOUT, short] {
        let mut term = FakeTerm::new(KEY, &answers("y", &[]));
        let mut ai = FakeAi {
            left: Some(left),
            ..FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes())
        };
        let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
        assert!(
            matches!(o, Outcome::Stop(c) if c == stop::TOO_LITTLE_TIME),
            "{left:?}"
        );
        assert!(ai.sent.is_empty() && !ai.finished);
        assert!(term.out.contains(&w(t::TOO_LITTLE_TIME_LINE)));
        assert!(!term.out.contains(&w(t::ASKING_LINE)));
    }
    // Exactly the answer's wait and the margin left: sent.
    let mut term = FakeTerm::new(KEY, &answers("y", &["y", "y", "y"]));
    let mut ai = FakeAi {
        left: Some(needed),
        ..FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes())
    };
    flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(!ai.sent.is_empty());
    // The fixed word is a reason the launcher accepts.
    assert!(pezate_setup_root::ctl::reason_ok(
        stop::TOO_LITTLE_TIME.as_bytes()
    ));
    assert!(needed < crate::FRONT_DEADLINE);
    assert!(crate::AFTER_ANSWER_MARGIN >= std::time::Duration::from_secs(60));
}

// ------------------------------------------------------------ consent

#[test]
fn n_n_and_no_send_nothing_and_other_answers_ask_again() {
    for consent in DECLINE {
        let mut term = FakeTerm::new(KEY, &answers(consent, &[]));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        match flow::run(&start(Language::En, None), &mut term, &mut ai) {
            Outcome::Stop(code) => assert_eq!(code, stop::DECLINED, "{consent:?}"),
            Outcome::Bundle(_) | Outcome::StopDetail(..) => panic!("{consent:?}"),
        }
        assert!(ai.sent.is_empty(), "{consent:?}");
        assert!(!ai.finished, "{consent:?}");
        assert!(term.out.contains(&w(t::NOT_SENT_LINE)));
        assert!(term.out.contains(&w(t::MANUAL_WAY)));
    }
    // Any other answer, v included, asks again; the end of input then
    // sends nothing.
    for consent in ASK_AGAIN.iter().chain(&["v"]) {
        let mut term = FakeTerm::new(KEY, &answers(consent, &[]));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        match flow::run(&start(Language::En, None), &mut term, &mut ai) {
            Outcome::Stop(code) => assert_eq!(code, stop::CANCELLED, "{consent:?}"),
            Outcome::Bundle(_) | Outcome::StopDetail(..) => panic!("{consent:?}"),
        }
        assert!(ai.sent.is_empty(), "{consent:?}");
        assert_eq!(
            term.out.matches(&w(t::CONSENT_PROMPT)).count(),
            2,
            "{consent:?}"
        );
    }
    // The end of input sends nothing either.
    let mut term = FakeTerm::new(KEY, &[OTHER, ENDPOINT, MODEL]);
    let mut ai = FakeAi::default();
    match flow::run(&start(Language::En, None), &mut term, &mut ai) {
        Outcome::Stop(code) => assert_eq!(code, stop::CANCELLED),
        Outcome::Bundle(_) | Outcome::StopDetail(..) => panic!(),
    }
    assert!(ai.sent.is_empty());
}

#[test]
fn an_empty_key_ends_without_the_ai() {
    let mut term = FakeTerm::new("", &[OTHER, ENDPOINT, MODEL, "y"]);
    let mut ai = FakeAi::default();
    match flow::run(&start(Language::En, None), &mut term, &mut ai) {
        Outcome::Stop(code) => assert_eq!(code, stop::NO_KEY),
        Outcome::Bundle(_) | Outcome::StopDetail(..) => panic!(),
    }
    assert!(ai.sent.is_empty());
    assert!(term.out.contains(&w(t::NO_KEY_LINE)));
    // Another service asks its endpoint first, then the key; the model
    // is not asked.
    let at = |s: &str| term.out.find(s).unwrap();
    assert!(at(&w(t::ENDPOINT_PROMPT)) < at(&w(t::KEY_PROMPT)));
    assert!(!term.out.contains(t::MODEL_PROMPT));
    // Enter alone gives no key: no star (the prompt names the star).
    assert!(!term.out.replace(&w(t::KEY_PROMPT), "").contains('*'));
}

/// After an accepted key, the stars typed stay on the prompt's line, one
/// per character; no other line says it was received, and nothing of
/// the key is shown.
#[test]
fn an_accepted_key_leaves_its_stars_and_no_received_line() {
    let long = "~".repeat(crate::KEY_MAX);
    for key in ["~", KEY, long.as_str()] {
        let mut term = FakeTerm::new(key, &[OTHER, ENDPOINT, MODEL]);
        let _ = flow::run(
            &start(Language::En, None),
            &mut term,
            &mut FakeAi::default(),
        );
        let out = &term.out;
        let marked = format!("{}{}\n", w(t::KEY_PROMPT), "*".repeat(key.len()));
        assert_eq!(out.matches(&marked).count(), 1, "{out}");
        assert!(!out.contains("received"), "{out}");
        assert!(key.len() < 3 || !out.contains(key), "{out}");
        // Right before the model is asked (the endpoint was asked
        // before the key).
        assert!(
            out.contains(&format!("{marked}\n{}", w(t::MODEL_PROMPT))),
            "{out}"
        );
    }
}

#[test]
fn bad_keys_endpoints_and_models_are_asked_again_then_end() {
    // A key with a space, then a good one.
    let mut term = FakeTerm::new("has space", &answers("n", &[]));
    term.secrets.push_back(KEY.into());
    let o = flow::run(
        &start(Language::En, None),
        &mut term,
        &mut FakeAi::default(),
    );
    assert!(matches!(o, Outcome::Stop(c) if c == stop::DECLINED));
    assert!(term.out.contains(&w(t::KEY_BAD)));
    assert!(!term.out.contains("has space"));
    // Too long: neither the key nor its length is shown.
    let long = "k".repeat(crate::KEY_MAX + 1);
    let mut term = FakeTerm::new(&long, &[OTHER, ENDPOINT]);
    term.secrets.push_back(long.clone());
    term.secrets.push_back(long.clone());
    let o = flow::run(
        &start(Language::En, None),
        &mut term,
        &mut FakeAi::default(),
    );
    assert!(matches!(o, Outcome::Stop(c) if c == stop::TOO_MANY_TRIES));
    assert!(!term.out.contains(&long[..20]));
    assert!(!term.out.contains("513"));
    // Endpoints the configuration refuses, with their fixed codes.
    let mut term = FakeTerm::new(
        KEY,
        &[
            OTHER,
            "http://ai.example.invalid",
            "https://10.0.0.1",
            "https://ai.example.invalid:8443",
        ],
    );
    let o = flow::run(
        &start(Language::En, None),
        &mut term,
        &mut FakeAi::default(),
    );
    assert!(matches!(o, Outcome::Stop(c) if c == stop::TOO_MANY_TRIES));
    for code in [
        pezate_config::ai::ENDPOINT_NOT_HTTPS,
        pezate_config::ai::ENDPOINT_IP_LITERAL,
        pezate_config::ai::ENDPOINT_PORT,
    ] {
        assert!(term.out.contains(&format!("{}{code}", t::ENDPOINT_BAD)));
    }
    let mut term = FakeTerm::new(KEY, &[OTHER, ENDPOINT, "bad model", "", "m\u{e9}"]);
    let o = flow::run(
        &start(Language::En, None),
        &mut term,
        &mut FakeAi::default(),
    );
    assert!(matches!(o, Outcome::Stop(c) if c == stop::TOO_MANY_TRIES));
    assert!(term.out.contains(&w(t::MODEL_BAD)));
}

// ------------------------------------------------------------ the key

#[test]
fn the_canary_key_is_never_shown_nor_sent_outside_akey_and_the_bundle_key() {
    let mut term = FakeTerm::new(KEY, &answers("v", &["y", "y", "y", "y", "y"]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    let b = bundle_of(&o);
    assert!(!term.out.contains(KEY));
    assert!(!term.out.contains("CANARY"));
    for (tag, p) in &ai.sent {
        if *tag == frame::AI_KEY {
            assert_eq!(p, KEY.as_bytes());
        } else {
            assert!(!contains(p, KEY.as_bytes()), "{tag:?}");
        }
    }
    // In the bundle, only as the value of `ai_key`.
    let parsed = pezate_config_apply::from_setup::parse_bundle(b.as_ref()).unwrap();
    assert_eq!(parsed.ai_key.as_ref().unwrap().bytes(), KEY.as_bytes());
    assert!(!parsed.config_toml.contains(KEY));
    let json: serde_json::Value = serde_json::from_slice(b.as_ref()).unwrap();
    let mut obj = json.as_object().unwrap().clone();
    obj.remove("ai_key");
    assert!(!serde_json::Value::Object(obj).to_string().contains(KEY));
    // Debug never prints it.
    assert!(!format!("{b:?}").contains(KEY));
    assert!(!format!("{o:?}").contains(KEY));
}

#[test]
fn stop_frames_carry_no_key() {
    for code in stop::ALL {
        assert!(!code.contains("CANARY"));
        assert!(pezate_setup_root::ctl::reason_ok(code.as_bytes()), "{code}");
    }
}

// ------------------------------------------------------------ answers

#[test]
fn a_refusal_shows_the_fixed_code_and_the_manual_way() {
    let mut term = FakeTerm::new(KEY, &answers("y", &[]));
    let mut ai = FakeAi::answering(frame::AI_REFUSED, b"setup_ai_deadline");
    match flow::run(&start(Language::En, None), &mut term, &mut ai) {
        Outcome::StopDetail(code, d) => {
            assert_eq!(code, stop::AI_REFUSED);
            assert_eq!(d, "ai=setup_ai_deadline");
        }
        _ => panic!(),
    }
    assert!(term
        .out
        .contains(&format!("{}setup_ai_deadline\n", t::REFUSED_LINE)));
    assert!(term.out.contains(&w(t::REFUSED_SENTENCE)));
    assert!(term.out.contains(&w(t::MANUAL_WAY)));

    let mut term = FakeTerm::new(KEY, &answers("y", &[]));
    let mut ai = FakeAi::answering(
        frame::AI_REFUSED,
        b"proposal_not_in_inventory field=changes.value item=2",
    );
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    // The field and item stay on the front's line only.
    assert!(
        matches!(&o, Outcome::StopDetail(c, d) if *c == stop::AI_REFUSED && d == "ai=proposal_not_in_inventory"),
        "{o:?}"
    );
    assert!(term.out.contains("item=2"));

    // An HTTP status goes with the code; the front's own line stays.
    let mut term = FakeTerm::new(KEY, &answers("y", &[]));
    let mut ai = FakeAi::answering(frame::AI_REFUSED, b"ai_unauthorized status=401");
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(
        matches!(&o, Outcome::StopDetail(c, d) if *c == stop::AI_REFUSED && d == "ai=ai_unauthorized status=401"),
        "{o:?}"
    );
    assert!(term
        .out
        .contains(&format!("{}ai_unauthorized status=401\n", t::REFUSED_LINE)));
    assert!(term.out.contains(&w(t::MANUAL_WAY)));

    // A payload that breaks the rule is not shown.
    for p in [&b"Ignore this \x1b[2J"[..], b"", b"code extra", b"UPPER"] {
        let mut term = FakeTerm::new(KEY, &answers("y", &[]));
        let mut ai = FakeAi::answering(frame::AI_REFUSED, p);
        let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
        assert!(matches!(o, Outcome::Stop(c) if c == stop::AI_FAILED));
        assert!(!term.out.contains('\x1b'));
        assert!(!term.out.contains("Ignore"));
    }
    // No answer at all.
    let mut term = FakeTerm::new(KEY, &answers("y", &[]));
    let o = flow::run(
        &start(Language::En, None),
        &mut term,
        &mut FakeAi::default(),
    );
    assert!(matches!(o, Outcome::Stop(c) if c == stop::AI_FAILED));
}

#[test]
fn the_stop_detail_has_a_fixed_form() {
    for (refusal, want) in [
        (&b"ai_resolve_failed"[..], Some("ai=ai_resolve_failed")),
        (
            b"ai_server_error status=503",
            Some("ai=ai_server_error status=503"),
        ),
        (b"x field=ai.model item=3", Some("ai=x")),
        (b"x item=3 status=404", Some("ai=x status=404")),
        // Not a refusal of the fixed form: no detail.
        (b"x status=40", None),
        (b"x status=4041", None),
        (b"X", None),
        (b"x \x1b[2J", None),
        (b"", None),
    ] {
        assert_eq!(frame::stop_detail(refusal).as_deref(), want, "{refusal:?}");
        if let Some(d) = want {
            assert!(frame::stop_detail_ok(d));
        }
    }
    // A code so long that the STOP payload would be over its limit: the
    // reason goes alone.
    let long = format!("{} status=401", "a".repeat(60));
    assert!(frame::refusal_ok(long.as_bytes()));
    assert_eq!(frame::stop_detail(long.as_bytes()), None);
    for bad in [
        "",
        "ai=",
        "ai=X",
        "x",
        "ai=x status=",
        "ai=x status=4011",
        "ai=x status=401 more",
        "ai=x field=y",
        "ai=x  status=401",
    ] {
        assert!(!frame::stop_detail_ok(bad), "{bad:?}");
    }
}

#[test]
fn the_launcher_reads_the_stop_detail_the_front_sends() {
    use pezate_setup_root::ctl;
    let d = frame::stop_detail(b"ai_unauthorized status=403").unwrap();
    let payload = format!("{} {d}", stop::AI_REFUSED);
    let got = ctl::parse_stop(payload.as_bytes()).unwrap();
    assert_eq!(got.reason, stop::AI_REFUSED);
    assert_eq!(
        got.ai,
        Some(ctl::AiDetail {
            code: "ai_unauthorized",
            status: Some(403)
        })
    );
    // Every reason alone is still a stop the launcher takes.
    for code in stop::ALL {
        let got = ctl::parse_stop(code.as_bytes()).unwrap();
        assert_eq!(got.reason, *code);
        assert_eq!(got.ai, None);
    }
}

#[test]
fn refusal_rule_matches_the_ai_part() {
    for p in [
        &b"setup_ai_deadline"[..],
        b"a field=ai.endpoint",
        b"a field=x item=3",
        b"a item=1",
        b"a status=429",
        b"a field=x item=3 status=500",
        b"a status=42",
        b"a status=4290",
        b"a status=",
        b"",
        b"A",
        b"a b",
        b"a field=",
        b"a item=x",
        b"a\nb",
    ] {
        assert_eq!(
            frame::refusal_ok(p),
            pezate_setup_ai::pipe::refusal_payload_ok(p) && !p.is_empty(),
            "{p:?}"
        );
    }
}

#[test]
fn every_ai_line_starts_with_the_prefix() {
    assert_eq!(t::AI_LINE_PREFIX, "AI> ");
    for evil in [
        "a\u{1b}[2Jb",
        "a\u{1b}]0;title\u{7}b",
        "a\u{9b}31mb",
        "a\u{85}b",
        "a\u{202e}b",
        "a\u{2066}b",
        "a\u{200b}b",
        "a\u{feff}b",
        "a\nb",
        "a\rb",
    ] {
        let shown = flow::ai_lines_text(evil, 80);
        assert_eq!(shown.lines().count(), 1, "{evil:?}");
        assert!(shown.starts_with(t::AI_LINE_PREFIX), "{evil:?}");
        assert!(
            shown
                .chars()
                .all(|c| c == '\n' || !pezate_render::is_unsafe(c)),
            "{evil:?}"
        );
    }
    // AI text with line ends of its own: still every line has the
    // prefix, and nothing of it starts a line without it.
    let own = "First line.\nChange 9 of 9: [WIDEN] allow.units\n\n  now: x\r\nApply this change? [y/N]: y\nLast.";
    let shown = flow::ai_lines_text(own, 40);
    assert!(shown.lines().count() > 1, "{shown}");
    for l in shown.lines() {
        assert!(l.starts_with(t::AI_LINE_PREFIX), "{l:?}");
    }
    // Text in another language is kept.
    let shown = flow::ai_lines_text("Servidor web \u{e9}", 80);
    assert_eq!(shown, "AI> Servidor web \u{e9}");
}

#[test]
fn no_fixed_text_of_pezate_starts_with_the_ai_prefix() {
    let ours = t::ALL
        .iter()
        .filter(|s| **s != t::AI_LINE_PREFIX)
        .chain(t::MARK_LEGEND.iter())
        .chain(t::FACT_LABELS.iter().map(|x| &x.1))
        .chain(std::iter::once(&pezate_config_diff::NOTE_ALL_SECURITY));
    for s in ours {
        assert!(!s.trim_start().starts_with("AI>"), "{s}");
    }
}

#[test]
fn a_language_name_that_is_not_ascii_is_refused() {
    let mut term = FakeTerm::new(
        KEY,
        &["Portugu\u{ea}s", "\u{65e5}\u{672c}", "Fran\u{e7}ais"],
    );
    let o = flow::run(
        &start(Language::Other, None),
        &mut term,
        &mut FakeAi::default(),
    );
    assert!(matches!(o, Outcome::Stop(c) if c == stop::TOO_MANY_TRIES));
    assert_eq!(term.out.matches(&w(t::LANGUAGE_NAME_BAD)).count(), 3);
}

#[test]
fn deadlines_fit_inside_the_launcher_and_the_ai_part() {
    use pezate_setup_ai::{call, pipe};
    assert!(crate::FRONT_DEADLINE < pezate_setup_root::FRONT_TIMEOUT);
    assert!(crate::FRONT_DEADLINE < pipe::FIRST_BYTE_WAIT);
    assert!(crate::ANSWER_TIMEOUT > pipe::REQUEST_TIMEOUT + call::TOTAL);
    assert!(crate::ANSWER_TIMEOUT + crate::AFTER_ANSWER_MARGIN < crate::FRONT_DEADLINE);
}

#[test]
fn proposals_the_strict_reader_or_the_merge_refuse_are_not_used() {
    let ask = r#"{"schema":"pezate-setup-proposal/1","kind":"ask","questions":[{"id":"q1","text":"Which?","options":[{"id":"a","text":"A"},{"id":"b","text":"B"}]}]}"#;
    let not_found = r#"{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{"field":"allow.units","op":"add","value":"cups.service","reason":"r"}],"summary":"s"}"#;
    let endpoint = r#"{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{"field":"ai.endpoint","op":"set","value":"x","reason":"r"}],"summary":"s"}"#;
    let escape = "{\"schema\":\"pezate-setup-proposal/1\",\"kind\":\"propose\",\"changes\":[{\"field\":\"allow.units\",\"op\":\"add\",\"value\":\"nginx.service\",\"reason\":\"\\u001b[2J\"}],\"summary\":\"s\"}";
    for p in [ask, not_found, endpoint, escape, "not json"] {
        let mut term = FakeTerm::new(KEY, &answers("y", &["y", "y", "y"]));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, p.as_bytes());
        match flow::run(&start(Language::En, None), &mut term, &mut ai) {
            Outcome::Stop(code) => assert_eq!(code, stop::PROPOSAL_INVALID, "{p}"),
            Outcome::Bundle(_) | Outcome::StopDetail(..) => panic!("{p}"),
        }
        assert!(term.out.contains(&w(t::PROPOSAL_INVALID_LINE)));
        assert!(!term.out.contains('\x1b'));
        assert!(!term.out.contains(&w(t::SELECT_PROMPT)));
    }
}

// ------------------------------------------------------------ choosing

#[test]
fn marks_come_from_table_a_and_enter_takes_every_change() {
    // Enter on every change.
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    let out = &term.out;
    // The note, the AI's summary once, the legend (a change carries a
    // mark), then each change: heading, values, the AI's reason, the
    // question.
    // The level chosen (Protect-1) shows as a [LOWER] line later: the
    // legend says why.
    // The legend's first line, an empty line, then its list.
    let legend: Vec<String> = t::MARK_LEGEND.iter().map(|l| w(l)).collect();
    let legend = format!(
        "{}\n\n{}\n\n{}",
        legend[0],
        legend[1..].join("\n"),
        w(t::MARK_LEVEL_LOWER)
    );
    let screen = format!(
        "\n== Proposed changes ==\n\n\
         {}\n{}\nAI> Allow the web server and give it longer to settle.\n\n{legend}\n\n\
         Change 1 of 4: [WIDEN] allow.units\n  now:      (none)\n  proposed: nginx.service\n\
         AI> The web server runs here.\n\nApply this change? [Y/n]: \n\n\
         Change 2 of 4: healthcheck.settle\n  now:      {}\n  proposed: 120\n\
         AI> Give the services two minutes to settle.\n\nApply this change? [Y/n]: \n\n\
         Change 3 of 4: [LOWER] rollback.mode\n  now:      auto\n  proposed: manual\n\
         AI> Roll back by hand.\n\nApply this change? [Y/n]: \n",
        w(t::AI_LINES_NOTE),
        w(t::AI_NOT_CHECKED_NOTE),
        pezate_config::SETTLE_DEFAULT_SECS
    );
    assert!(out.contains(&screen), "{out}");
    assert_eq!(out.matches(&w(t::AI_LINES_NOTE)).count(), 1);
    assert_eq!(out.matches(&w(t::AI_NOT_CHECKED_NOTE)).count(), 1);
    assert_eq!(out.matches(&w(t::SELECT_PROMPT)).count(), 3);
    lines_hold(out, 3);
    // Enter on each: every change is taken, marked or not.
    let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(&o).as_ref()).unwrap();
    let cfg = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
    assert_eq!(cfg.healthcheck.settle, 120);
    assert!(cfg.allow.units.iter().any(|u| u == "nginx.service"));
    assert_eq!(cfg.rollback.mode, pezate_config::RollbackMode::Manual);

    // y on each marked change, n on the unmarked one.
    let mut term = FakeTerm::new(KEY, &answers("y", &["y", "n", "y", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(&o).as_ref()).unwrap();
    let cfg = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
    assert_eq!(cfg.healthcheck.settle, pezate_config::SETTLE_DEFAULT_SECS);
    assert!(cfg.allow.units.iter().any(|u| u == "nginx.service"));
    assert_eq!(cfg.rollback.mode, pezate_config::RollbackMode::Manual);
    assert!(term.out.contains(&w(t::RESULT_HEADER)));
    assert!(term.out.contains("[DESTINATION]"));
}

#[test]
fn all_security_shows_its_fixed_note() {
    let p = r#"{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{"field":"allow.packages_all_security","op":"set","value":true,"reason":"r"}],"summary":"s"}"#;
    let mut term = FakeTerm::new(KEY, &answers("y", &[""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, p.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    bundle_of(&o);
    assert!(term.out.contains(&format!(
        "Change 1 of 1: [WIDEN] allow.packages_all_security\n  now:      false\n  \
         proposed: true\n    {}\nAI> r\n\nApply this change? [Y/n]: ",
        pezate_config_diff::NOTE_ALL_SECURITY
    )));
}

/// The AI's proposal that sets `allow.packages_all_security` itself.
const ALL_SECURITY_PROPOSAL: &str = r#"{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{"field":"allow.packages_all_security","op":"set","value":true,"reason":"r"}],"summary":"s"}"#;

/// pezate's own change as it is shown after the three changes of
/// [`PROPOSAL`], up to and including its question.
fn own_all_security_screen() -> String {
    format!(
        "\nChange 4 of 4: [WIDEN] allow.packages_all_security\n  now:      false\n  \
         proposed: true\n{}\n\n{}\n\n{}\n\n{}",
        w(&format!("    {}", pezate_config_diff::NOTE_ALL_SECURITY)),
        w(t::ALL_SECURITY_OWN),
        w(t::ALL_SECURITY_WHAT),
        w(t::ALL_SECURITY_PROMPT)
    )
}

/// `allow.packages_all_security` of the bundle's configuration, and
/// whether its text holds the line that sets it.
fn all_security_of(o: &Outcome) -> (bool, bool) {
    let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(o).as_ref()).unwrap();
    let cfg = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
    (
        cfg.allow.packages_all_security,
        b.config_toml.contains("packages_all_security = true\n"),
    )
}

#[test]
fn pezate_adds_its_own_all_security_question_after_the_ai_changes() {
    // Enter alone on every question: the default is yes.
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    let out = &term.out;
    assert!(out.contains(&own_all_security_screen()), "{out}");
    assert_eq!(out.matches(&w(t::ALL_SECURITY_PROMPT)).count(), 1);
    assert_eq!(out.matches(&w(t::SELECT_PROMPT)).count(), 3);
    // After the AI's last change, and before the result.
    let at = out.find(&w(t::ALL_SECURITY_PROMPT)).unwrap();
    assert!(out.rfind(&w(t::SELECT_PROMPT)).unwrap() < at);
    assert!(at < out.find(&w(t::RESULT_HEADER)).unwrap());
    // No line of pezate's own change is one of the AI's.
    let own = &out[out.find("\nChange 4 of 4: ").unwrap()..at];
    assert!(!own.contains("AI>"), "{own}");
    assert_eq!(all_security_of(&o), (true, true));
    assert!(out.contains("allow.packages_all_security false -> true [WIDEN]\n"));
    root_accepts(bundle_of(&o), None, "en");
}

#[test]
fn the_all_security_answer_decides_the_setting() {
    // y writes it.
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", "y"]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert_eq!(all_security_of(&o), (true, true));

    // n, N and no leave it out; the AI's changes are still taken.
    for no in ["n", "N", "no"] {
        let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", no]));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
        assert_eq!(all_security_of(&o), (false, false), "{no}");
        assert!(!term.out[term.out.find(&w(t::RESULT_HEADER)).unwrap()..]
            .contains("allow.packages_all_security"));
        let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(&o).as_ref()).unwrap();
        let cfg = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
        assert_eq!(cfg.healthcheck.settle, 120);
        root_accepts(bundle_of(&o), None, "en");
    }

    // Any other answer asks again; the end of input never counts as yes.
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", "Y", "yes", "y"]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert_eq!(term.out.matches(&w(t::ALL_SECURITY_PROMPT)).count(), 3);
    assert_eq!(all_security_of(&o), (true, true));
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CANCELLED));
}

#[test]
fn the_all_security_question_is_not_added_when_the_setting_is_already_true() {
    let current = b"[allow]\npackages_all_security = true\n";
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, Some(current)), &mut term, &mut ai);
    let out = &term.out;
    assert!(out.contains("\nChange 3 of 3: "), "{out}");
    assert!(!out.contains(&w(t::ALL_SECURITY_PROMPT)), "{out}");
    assert!(!out.contains(&w(t::ALL_SECURITY_OWN)), "{out}");
    assert!(!out.contains("allow.packages_all_security"), "{out}");
    assert_eq!(all_security_of(&o), (true, true));
    root_accepts(bundle_of(&o), Some(current), "en");

    // With the setting false in the current file, it is added.
    let current = b"[allow]\npackages_all_security = false\n";
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, Some(current)), &mut term, &mut ai);
    assert!(
        term.out.contains(&own_all_security_screen()),
        "{}",
        term.out
    );
    assert_eq!(all_security_of(&o), (true, true));
    root_accepts(bundle_of(&o), Some(current), "en");
}

#[test]
fn the_all_security_question_is_not_added_twice_when_the_ai_proposed_it() {
    for (answer, set) in [("", true), ("n", false)] {
        let mut term = FakeTerm::new(KEY, &answers("y", &[answer]));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, ALL_SECURITY_PROPOSAL.as_bytes());
        let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
        let out = &term.out;
        assert!(
            out.contains("\nChange 1 of 1: [WIDEN] allow.packages_all_security\n"),
            "{out}"
        );
        assert_eq!(
            out.matches(": [WIDEN] allow.packages_all_security\n")
                .count(),
            1
        );
        assert_eq!(out.matches(&w(t::SELECT_PROMPT)).count(), 1);
        assert!(!out.contains(&w(t::ALL_SECURITY_PROMPT)), "{out}");
        assert!(!out.contains(&w(t::ALL_SECURITY_OWN)), "{out}");
        assert_eq!(all_security_of(&o), (set, set), "{answer}");
    }
}

#[test]
fn the_own_all_security_change_is_built_only_when_it_is_missing() {
    use pezate_setup_proposal::{Field, Op, Value};
    let inventory = facts::check(facts::strip(&inspector_output()).unwrap())
        .unwrap()
        .inventory;
    let mut base = pezate_config::parse_for(b"", crate::FORMAT).unwrap();
    let (change, applied) = flow::own_all_security(&base, &[], &inventory).unwrap();
    assert_eq!(change.field, Field::AllowPackagesAllSecurity);
    assert_eq!(change.op, Op::Set);
    assert_eq!(change.value, Value::Bool(true));
    assert_eq!(applied.field, change.field);
    assert_eq!(applied.mark, Some(pezate_setup_proposal::Mark::Widen));
    // The AI's change of the same key that makes a difference: asked
    // there, so not added.
    assert!(flow::own_all_security(&base, std::slice::from_ref(&applied), &inventory).is_none());
    // Already true.
    base.allow.packages_all_security = true;
    assert!(flow::own_all_security(&base, &[], &inventory).is_none());
}

#[test]
fn the_all_security_question_follows_the_language() {
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::Ja, None), &mut term, &mut ai);
    for english in [
        t::ALL_SECURITY_OWN,
        t::ALL_SECURITY_WHAT,
        t::ALL_SECURITY_PROMPT,
    ] {
        let shown = t::tr(Lang::Ja, english);
        assert_ne!(shown, english);
        assert!(term.out.contains(&w(shown)), "{}", term.out);
        assert!(!term.out.contains(english), "{}", term.out);
    }
    assert_eq!(all_security_of(&o), (true, true));
}

// ------------------------------------------------------------ the bundle

/// The bundle passes the root writer's own reader and checks.
fn root_accepts(b: &Secret, current: Option<&[u8]>, language: &str) {
    use pezate_config_apply::from_setup::{check_fixed_fields, check_fixed_sections, parse_bundle};
    let parsed = parse_bundle(b.as_ref()).unwrap();
    assert_eq!(parsed.language.tag(), language);
    let base = match current {
        Some(c) => pezate_plan_model::hash_bytes(c),
        None => pezate_config_apply::from_setup::BASE_NONE.to_string(),
    };
    assert_eq!(parsed.base_sha256, base);
    let cur = current.map(|c| pezate_config::parse(c).unwrap());
    let proposed = pezate_config::parse(parsed.config_toml.as_bytes()).unwrap();
    assert!(pezate_config::ai::check(&proposed.ai).unwrap().is_some());
    assert_eq!(proposed.ai.language, parsed.language.tag());
    let d = pezate_config_diff::diff(cur.as_ref(), &proposed).unwrap();
    check_fixed_fields(&d).unwrap();
    check_fixed_sections(cur.as_ref(), &proposed).unwrap();
    // The level, with the offer root would make from the same facts.
    let offer = pezate_config::level_offer::level_offer(
        facts::check(facts::strip(&inspector_output()).unwrap())
            .unwrap()
            .level,
    );
    pezate_config_apply::from_setup::check_person_chosen(
        cur.as_ref(),
        current,
        &proposed,
        parsed.config_toml.as_bytes(),
        &offer,
    )
    .unwrap();
    // The launcher reads the frame the binary writes.
    let mut wire = Vec::new();
    frame::write_frame(&mut wire, frame::BUNDLE, b.as_ref()).unwrap();
    let (tag, p) = pezate_setup_root::ctl::read_frame(
        &mut &wire[..],
        &[pezate_setup_root::ctl::BUNDLE, pezate_setup_root::ctl::STOP],
    )
    .unwrap();
    assert_eq!(tag, pezate_setup_root::ctl::BUNDLE);
    assert_eq!(p.as_ref(), b.as_ref());
}

#[test]
fn the_bundle_matches_the_root_reader_with_and_without_a_current_file() {
    let mut term = FakeTerm::new(KEY, &answers("y", &["y", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    root_accepts(bundle_of(&o), None, "en");

    let current = b"# by hand\n[snapshot]\nretain_days = 10\n";
    let mut term = FakeTerm::new(KEY, &answers("y", &["y", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, Some(current)), &mut term, &mut ai);
    root_accepts(bundle_of(&o), Some(current), "en");
}

#[test]
fn other_language_sends_its_name_and_writes_it() {
    let mut lines = vec!["Portuguese"];
    lines.extend(answers("y", &["", "", "", ""]));
    let mut term = FakeTerm::new(KEY, &lines);
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::Other, None), &mut term, &mut ai);
    // `other` shows the fixed texts in English.
    assert!(term.out.starts_with(&format!("{}\n", t::TITLE)));
    assert_eq!(ai.sent[2].1, b"other Portuguese");
    let wire = ai.wire();
    let req = pezate_setup_ai::pipe::read_request(&mut &wire[..]).unwrap();
    assert_eq!(req.language, Language::Other);
    assert_eq!(req.language_name.as_deref(), Some("Portuguese"));
    root_accepts(bundle_of(&o), None, "other");
    let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(&o).as_ref()).unwrap();
    let cfg = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
    assert_eq!(cfg.ai.language_name.as_deref(), Some("Portuguese"));

    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::Ja, None), &mut term, &mut ai);
    assert!(!term.out.contains(&w(t::TITLE)));
    assert_eq!(ai.sent[2].1, b"ja");
    root_accepts(bundle_of(&o), None, "ja");
}

#[test]
fn a_current_file_that_does_not_parse_stops_before_the_key() {
    let mut term = FakeTerm::new(KEY, &answers("y", &[]));
    let mut ai = FakeAi::default();
    let o = flow::run(
        &start(Language::En, Some(b"[nope]\nx = 1\n")),
        &mut term,
        &mut ai,
    );
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CONFIG_INVALID));
    assert!(!term.out.contains(&w(t::KEY_PROMPT)));
}

#[test]
fn the_bundle_escapes_and_refuses_bytes() {
    let key = Secret::from_slice(b"k\"\\y");
    let b = bundle::build("none", "a = \"x\\\\y\"\n", "en", &key).unwrap();
    let v: serde_json::Value = serde_json::from_slice(b.as_ref()).unwrap();
    assert_eq!(v["ai_key"], "k\"\\y");
    assert_eq!(v["config_toml"], "a = \"x\\\\y\"\n");
    assert_eq!(
        bundle::build("none", "\u{e9}", "en", &key).unwrap_err(),
        bundle::BundleError::Bytes
    );
    assert_eq!(
        bundle::build("none", "a", "en", &Secret::from_slice(b"a b")).unwrap_err(),
        bundle::BundleError::Bytes
    );
    let big = "a".repeat(frame::BUNDLE_MAX);
    assert_eq!(
        bundle::build("none", &big, "en", &key).unwrap_err(),
        bundle::BundleError::TooLarge
    );
    assert_eq!(
        bundle::base_sha256(Some(b"abc")),
        pezate_plan_model::hash_bytes(b"abc")
    );
}

// ------------------------------------------------------------ contracts

#[test]
fn tags_and_limits_agree_with_the_launcher_and_the_ai_part() {
    use pezate_setup_ai::pipe as ai;
    use pezate_setup_root::ctl;
    assert_eq!(frame::CTL_PROTOCOL, ctl::PROTOCOL);
    for (ours, theirs) in [
        (frame::DUMPABLE, ctl::DUMPABLE),
        (frame::HELLO, ctl::HELLO),
        (frame::FACTS, ctl::FACTS),
        (frame::CONFIG, ctl::CONFIG),
        (frame::NO_CONFIG, ctl::NO_CONFIG),
        (frame::BUNDLE, ctl::BUNDLE),
        (frame::STOP, ctl::STOP),
        (frame::AI_AGAIN, ctl::AI_AGAIN),
        (frame::AI_SOCKET, ctl::AI_SOCKET),
    ] {
        assert_eq!(ours, theirs);
        assert_eq!(frame::limit(ours), ctl::limit(theirs));
    }
    // The front stops asking for a new AI part where the launcher
    // stops starting one, and waits longer than the launcher takes.
    assert_eq!(crate::AI_RENEW_MAX, pezate_setup_root::AI_RENEW_MAX);
    assert!(
        crate::AI_RENEW_WAIT
            > pezate_setup_root::REAP_TIMEOUT + pezate_setup_root::DUMPABLE_TIMEOUT
    );
    for (ours, theirs) in [
        (frame::AI_ENDPOINT, ai::ENDPOINT),
        (frame::AI_MODEL, ai::MODEL),
        (frame::AI_LANGUAGE, ai::LANGUAGE),
        (frame::AI_KEY, ai::KEY),
        (frame::AI_FACTS, ai::FACTS),
        (frame::AI_PROPOSAL, ai::PROPOSAL),
        (frame::AI_REFUSED, ai::REFUSED),
    ] {
        assert_eq!(ours, theirs);
        assert_eq!(frame::limit(ours), ai::limit(theirs));
    }
    assert_eq!(frame::FACTS_MAX, pezate_setup_inspect::FACTS_MAX);
    assert_eq!(frame::FACTS_MAX, pezate_setup_root::FACTS_MAX);
    // The configuration the launcher passes on (CONF) is at most what the
    // root writer reads and parses (pezate_config::MAX_BYTES, the limit of
    // pezate_config::parse and of pezate-config-apply's reads of
    // pezate.toml), and what the launcher itself reads.
    assert_eq!(frame::CONFIG_MAX, pezate_config::MAX_BYTES);
    assert_eq!(frame::CONFIG_MAX, pezate_setup_root::CONFIG_MAX);
    assert_eq!(
        frame::BUNDLE_MAX,
        pezate_config_apply::from_setup::BUNDLE_MAX
    );
    assert_eq!(crate::KEY_MAX, pezate_config_apply::from_setup::KEY_MAX);
    assert_eq!(crate::KEY_MAX, ai::KEY_MAX);
    assert_eq!(
        bundle::BASE_NONE,
        pezate_config_apply::from_setup::BASE_NONE
    );
    let langs: Vec<&str> = Language::ALL.iter().map(|l| l.tag()).collect();
    assert_eq!(langs, pezate_setup_root::args::LANGS);
}

#[test]
fn hello_is_received_with_its_two_descriptors_then_the_facts_and_config() {
    use pezate_setup_root::ctl;
    let pair = || {
        let (a, b) = UnixStream::pair().unwrap();
        (OwnedFd::from(a), OwnedFd::from(b))
    };
    let (root, front) = pair();
    let (ai_front, ai_other) = pair();
    let (tty_a, tty_b) = pair();
    pezate_setup_root::real::send_hello(&root, "ja", &tty_a, &ai_front).unwrap();
    let facts = inspector_output();
    let mut w = std::fs::File::from(root.try_clone().unwrap());
    ctl::write_frame(&mut w, ctl::FACTS, &facts).unwrap();
    ctl::write_frame(&mut w, ctl::CONFIG, b"[ai]\n").unwrap();

    let hello = real::receive_hello(front.as_fd()).unwrap();
    assert_eq!(hello.language, Language::Ja);
    let s = real::receive_rest(&mut real::FdIo(front.as_fd()), hello.language).unwrap();
    assert_eq!(s.facts, facts);
    assert_eq!(s.config.as_deref(), Some(&b"[ai]\n"[..]));
    // The descriptors are the terminal's and the AI part's.
    rustix::io::write(&hello.tty, b"t").unwrap();
    let mut one = [0u8; 1];
    rustix::io::read(&tty_b, &mut one).unwrap();
    assert_eq!(&one, b"t");
    let mut ai = real::AiSocket::new(
        hello.ai,
        std::time::Instant::now() + std::time::Duration::from_secs(30),
    );
    ai.send(frame::AI_MODEL, b"m").unwrap();
    ai.finish_sending().unwrap();
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(ai_other), &mut got).unwrap();
    assert_eq!(got, b"AMOD\0\0\0\x01m");
    // The terminal is close-on-exec (MSG_CMSG_CLOEXEC).
    let fl = rustix::io::fcntl_getfd(&hello.tty).unwrap();
    assert!(fl.contains(rustix::io::FdFlags::CLOEXEC));

    // NOCF, and a HELO without descriptors is refused.
    let (root, front) = pair();
    let mut w = std::fs::File::from(root);
    ctl::write_frame(&mut w, ctl::HELLO, b"pezate-setup-ctl/1 lang=en").unwrap();
    assert_eq!(
        real::receive_hello(front.as_fd()).unwrap_err(),
        FrameError::Protocol
    );
    let (root, front) = pair();
    let mut w = std::fs::File::from(root);
    ctl::write_frame(&mut w, ctl::FACTS, &facts).unwrap();
    ctl::write_frame(&mut w, ctl::NO_CONFIG, b"").unwrap();
    let s = real::receive_rest(&mut real::FdIo(front.as_fd()), Language::En).unwrap();
    assert_eq!(s.config, None);
}

#[test]
fn hello_language_is_the_closed_list() {
    assert_eq!(
        frame::hello_language(b"pezate-setup-ctl/1 lang=other"),
        Some(Language::Other)
    );
    for bad in [
        &b"pezate-setup-ctl/1 lang=EN"[..],
        b"pezate-setup-ctl/1 lang=",
        b"pezate-setup-ctl/2 lang=en",
        b"pezate-setup-ctl/1  lang=en",
        b"pezate-setup-ctl/1 lang=en ",
    ] {
        assert_eq!(frame::hello_language(bad), None, "{bad:?}");
    }
}

// ------------------------------------------------------------ texts

#[test]
fn fixed_texts_are_printable_ascii_and_distinct() {
    let mut seen = std::collections::BTreeSet::new();
    for s in t::ALL.iter().chain(t::FACT_LABELS.iter().map(|x| &x.1)) {
        assert!(!s.is_empty());
        assert!(s.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{s}");
        assert!(seen.insert(*s), "repeated: {s}");
    }
    assert!(t::ALL.contains(&t::CONSENT_TERMS));
    assert!(t::CONSENT_TERMS.contains("pezate cannot accept them on your behalf"));
}

#[test]
fn dependencies_stay_small() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .unwrap();
    let doc: toml::Table = text.parse().unwrap();
    let mut deps: Vec<&str> = doc["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    deps.sort_unstable();
    assert_eq!(
        deps,
        [
            "pezate-config",
            "pezate-config-diff",
            "pezate-i18n",
            "pezate-pkgver",
            "pezate-render",
            "pezate-setup-inspect",
            "pezate-setup-proposal",
            "pezate-setup-screen",
            "pezate-term",
            "rustix",
            "serde",
            "serde_json",
            "sha2",
        ]
    );
}

#[test]
fn the_sources_write_no_file_and_no_log() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    for name in [
        "lib.rs",
        "main.rs",
        "flow.rs",
        "frame.rs",
        "facts.rs",
        "bundle.rs",
        "real.rs",
        "secret.rs",
        "term.rs",
        "texts.rs",
        "full.rs",
        "ui.rs",
    ] {
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        for word in [
            "std::fs",
            "File::create",
            "OpenOptions",
            "println!",
            "eprintln!",
            "dbg!",
            "openat",
            "std::net",
        ] {
            assert!(!text.contains(word), "{name}: {word}");
        }
    }
}

// ------------------------------------------------------------ hardening

/// On the proposal screen of `out`: every line that starts with the AI
/// prefix fits the default width; pezate writes exactly one heading per
/// change, and each question comes right after an AI line (the last line
/// of the change's reason), never inside or before it.
fn lines_hold(out: &str, changes: usize) {
    let screen = &out[out.find(&w(t::AI_LINES_NOTE)).unwrap()..];
    let lines: Vec<&str> = screen.lines().collect();
    let mut heads = 0;
    let mut questions = 0;
    for (i, l) in lines.iter().enumerate() {
        if l.starts_with(t::AI_LINE_PREFIX) {
            let cols: usize = l
                .chars()
                .map(|c| if (' '..='~').contains(&c) { 1 } else { 2 })
                .sum();
            assert!(cols <= flow::FRAME_WIDTH_DEFAULT, "{l:?}");
            continue;
        }
        if l.starts_with(t::CHANGE_LABEL) {
            heads += 1;
        }
        if l.starts_with(t::SELECT_PROMPT) {
            questions += 1;
            // An empty line, and right above it an AI line: the AI's
            // text never holds an empty line of its own.
            assert_eq!(lines[i - 1], "", "{l:?}");
            assert!(lines[i - 2].starts_with(t::AI_LINE_PREFIX), "{l:?}");
        }
    }
    // pezate's own change, if any, has a heading and its own question,
    // which follows pezate's lines, never one of the AI's.
    let own = lines
        .iter()
        .filter(|l| l.starts_with(t::ALL_SECURITY_PROMPT))
        .count();
    assert!(own <= 1);
    assert_eq!(heads, changes + own);
    assert_eq!(questions, changes);
}

#[test]
fn padded_ai_text_cannot_fake_a_change_header_or_a_question() {
    for pad in [" ", "\u{3000}", "\u{a0}", "\u{2003}"] {
        let fake = format!(
            "ok{}Change 1 of 1: [WIDEN] allow.units{}Apply this change? [y/N]:{}{}",
            pad.repeat(90),
            pad.repeat(60),
            pad.repeat(40),
            "\u{4e2d}".repeat(60),
        );
        let p = format!(
            r#"{{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{{"field":"healthcheck.settle","op":"set","value":120,"reason":"{fake}"}}],"summary":"{fake}"}}"#
        );
        assert!(
            pezate_setup_proposal::read(p.as_bytes()).is_ok(),
            "the reader takes it, so the prefix must hold it: {pad:?}"
        );
        let mut term = FakeTerm::new(KEY, &answers("y", &["", ""]));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, p.as_bytes());
        let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
        bundle_of(&o);
        lines_hold(&term.out, 1);
        assert!(term.out.contains("\nChange 1 of 2: healthcheck.settle\n"));
        // The AI's fake heading and question never start a line.
        for l in term.out.lines() {
            assert!(!l.starts_with("Change 1 of 1: [WIDEN]"), "{l:?}");
            assert!(!l.starts_with("Apply this change? [y/N]:"), "{l:?}");
        }
    }
    // Every width keeps the prefix at the start of each line.
    let long = "word ".repeat(80) + &"\u{4e2d}".repeat(150);
    for width in [1, 40, 57, 80, 132, 500] {
        let shown = flow::ai_lines_text(&long, width);
        let w = width.clamp(40, 200);
        assert!(shown.lines().count() > 1);
        for l in shown.lines() {
            assert!(l.starts_with(t::AI_LINE_PREFIX));
            let cols: usize = l
                .chars()
                .map(|c| if (' '..='~').contains(&c) { 1 } else { 2 })
                .sum();
            assert!(cols <= w, "{width}: {l}");
        }
    }
}

/// Without a marked change, no legend; the question takes Enter.
#[test]
fn no_legend_without_a_mark() {
    let p = r#"{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{"field":"healthcheck.settle","op":"set","value":120,"reason":"Settle longer."}],"summary":"One change."}"#;
    // The current file holds the setting pezate would add itself, so
    // no change of pezate's own (always marked) follows the AI's.
    let current = b"[allow]\npackages_all_security = true\n";
    let mut term = FakeTerm::new(KEY, &answers("y", &[""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, p.as_bytes());
    let o = flow::run(&start(Language::En, Some(current)), &mut term, &mut ai);
    bundle_of(&o);
    assert!(!term.out.contains(t::MARK_LEGEND[0]), "{}", term.out);
    assert!(term.out.contains(&format!(
        "{}\n{}\nAI> One change.\n\nChange 1 of 1: healthcheck.settle\n",
        w(t::AI_LINES_NOTE),
        w(t::AI_NOT_CHECKED_NOTE)
    )));

    // With pezate's own change, which carries [WIDEN], the legend is
    // shown once, before the AI's first change.
    let mut term = FakeTerm::new(KEY, &answers("y", &["", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, p.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    bundle_of(&o);
    assert_eq!(term.out.matches(t::MARK_LEGEND[0]).count(), 1);
    assert!(
        term.out.find(t::MARK_LEGEND[0]).unwrap()
            < term
                .out
                .find("\nChange 1 of 2: healthcheck.settle\n")
                .unwrap()
    );
}

/// The answers of the setup's yes/no questions: Enter alone and `y`
/// proceed; `n`, `N` and `no` decline; anything else asks again (`Y`,
/// `yes` and yes in another language included).
const PROCEED: &[&str] = &["", "y"];
const DECLINE: &[&str] = &["n", "N", "no"];
const ASK_AGAIN: &[&str] = &[
    "Y",
    "yes",
    "Yes",
    "YES",
    "ok",
    "1",
    " ",
    "y ",
    " y",
    "ja",
    "oui",
    "s\u{ed}",
    "si",
    "\u{306f}\u{3044}",
    "\u{c608}",
    "\u{662f}",
    "nein",
    "non",
    "x",
];

#[test]
fn yes_no_follows_the_acceptance_table() {
    for a in PROCEED {
        assert_eq!(flow::yes_no(a), Some(true), "{a:?}");
    }
    for a in DECLINE {
        assert_eq!(flow::yes_no(a), Some(false), "{a:?}");
    }
    for a in ASK_AGAIN {
        assert_eq!(flow::yes_no(a), None, "{a:?}");
    }
}

/// Each change, marked or not, takes the table in every language: an
/// answer that asks again shows the same question again, then the next
/// answer counts.
#[test]
fn each_change_takes_the_acceptance_table_in_every_language() {
    for lang in [
        Language::En,
        Language::Zh,
        Language::Fr,
        Language::De,
        Language::Es,
        Language::Ja,
        Language::Ko,
    ] {
        let prompt = t::tr(lang_of(lang), t::SELECT_PROMPT);
        assert!(prompt.contains("[Y/n]"), "{lang:?}");
        for (answer, taken) in PROCEED
            .iter()
            .map(|a| (*a, true))
            .chain(DECLINE.iter().map(|a| (*a, false)))
        {
            // The first change ([WIDEN] allow.units) gets `answer`, after
            // two answers that ask again; the other two get Enter.
            let mut lines = answers("y", &[ASK_AGAIN[0], ASK_AGAIN[1], answer, "", "", ""]);
            lines[3] = LEVEL;
            let mut term = FakeTerm::new(KEY, &lines);
            let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
            let o = flow::run(&start(lang, None), &mut term, &mut ai);
            let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(&o).as_ref()).unwrap();
            let cfg = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
            assert_eq!(
                cfg.allow.units.iter().any(|u| u == "nginx.service"),
                taken,
                "{lang:?} {answer:?}"
            );
            // Asked three times for the first change, once for each of
            // the other two: never skipped, one at a time.
            assert_eq!(term.out.matches(prompt).count(), 5, "{lang:?} {answer:?}");
        }
    }
}

/// The language of the tables for a [`Language`].
fn lang_of(l: Language) -> Lang {
    Lang::from_tag(l.tag()).unwrap_or(Lang::En)
}

#[test]
fn every_marked_change_is_asked_on_its_own_and_enter_takes_it() {
    let mut term = FakeTerm::new(KEY, &answers("", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(&o).as_ref()).unwrap();
    let cfg = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
    assert!(cfg.allow.units.iter().any(|u| u == "nginx.service"));
    assert_eq!(cfg.rollback.mode, pezate_config::RollbackMode::Manual);
    assert_eq!(cfg.healthcheck.settle, 120);
    // Three changes, three questions, each after its own heading.
    assert_eq!(term.out.matches(&w(t::SELECT_PROMPT)).count(), 3);
    for k in 1..=3 {
        let head = format!("Change {k} of 4: ");
        let at = term.out.find(&head).unwrap();
        // The question comes before the next change's heading.
        let asked = term.out[at..].find(&w(t::SELECT_PROMPT)).unwrap();
        assert!(!term.out[at + head.len()..at + asked].contains("Change "));
        assert_eq!(term.out[at..].matches(&w(t::SELECT_PROMPT)).count(), 4 - k);
    }
}

/// The end of input, a stray Enter typed before the question, and input
/// that is not a terminal never proceed, at the consent question and at
/// a change.
#[test]
fn eof_a_stray_enter_and_a_non_terminal_never_proceed() {
    // The end of input at consent: nothing sent.
    let mut lines = answers("", &[]);
    lines.pop();
    let mut term = FakeTerm::new(KEY, &lines);
    let mut ai = FakeAi::default();
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CANCELLED));
    assert!(ai.sent.is_empty());
    // A stray Enter typed ahead of the consent question is dropped; the
    // end of input follows: nothing sent.
    let mut lines: Vec<String> = answers("", &[]).iter().map(|s| s.to_string()).collect();
    lines.pop();
    lines.push(format!("{AHEAD}"));
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let mut term = FakeTerm::new(KEY, &refs);
    let mut ai = FakeAi::default();
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CANCELLED));
    assert!(ai.sent.is_empty());
    // Without the flush the stray Enter would have sent: the same lines
    // with the Enter typed after the question do send.
    let mut term = FakeTerm::new(KEY, &answers("", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    bundle_of(&flow::run(&start(Language::En, None), &mut term, &mut ai));
    assert!(!ai.sent.is_empty());
    // A stray Enter before a change, then the end of input: no bundle.
    let mut lines: Vec<String> = answers("y", &[]).iter().map(|s| s.to_string()).collect();
    lines.push(format!("{AHEAD}"));
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let mut term = FakeTerm::new(KEY, &refs);
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CANCELLED));
    // Not a terminal: an empty line is never read as yes.
    let mut term = FakeTerm::new(KEY, &answers("", &["", "", ""]));
    term.not_tty = true;
    let mut ai = FakeAi::default();
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CANCELLED));
    assert!(ai.sent.is_empty());
    assert!(!term.out.contains(&w(t::CONSENT_PROMPT)));
}

/// A line that the end of input cuts before its newline is not an
/// answer: `\r` or `y` and then the end read as the end of input, so the
/// question stops and never proceeds.
#[test]
fn a_line_ended_by_the_end_of_input_is_the_end_of_input() {
    let line = |b: &[u8]| {
        let mut it = b.iter().copied();
        crate::term::line_of(|| Ok(it.next())).unwrap()
    };
    for cut in [&b""[..], b"\r", b"y", b"n", b"yes", b"y\r"] {
        assert_eq!(line(cut), None, "{cut:?}");
    }
    // A line too long to keep, cut by the end: the end of input too.
    assert_eq!(line(&[b'y'; crate::term::LINE_MAX + 10]), None);
    // With its newline a line is an answer, as before.
    assert_eq!(line(b"\n").as_deref(), Some(""));
    assert_eq!(line(b"\r\n").as_deref(), Some(""));
    assert_eq!(line(b"y\n").as_deref(), Some("y"));
    assert_eq!(line(b"y\r\nn").as_deref(), Some("y"));
    // The end of input at the consent question: nothing is sent.
    let mut lines = answers("", &[]);
    lines.pop();
    let mut term = FakeTerm::new(KEY, &lines);
    let mut ai = FakeAi::default();
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CANCELLED));
    assert!(ai.sent.is_empty());
}

/// Every question waits until it is on the screen (`flush_output`)
/// right after it is written; the consent question then waits
/// [`flow::QUIET_BEFORE_READ`] and drops input again before it reads.
#[test]
fn the_question_is_on_the_screen_before_its_answer_is_read() {
    let mut term = FakeTerm::new(KEY, &answers("", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    bundle_of(&flow::run(&start(Language::En, None), &mut term, &mut ai));
    let calls = &term.calls;
    let reads: Vec<usize> = (0..calls.len()).filter(|&i| calls[i] == "read").collect();
    assert_eq!(reads.len(), answers("", &["", "", "", ""]).len());
    let mut quiet = 0;
    for &r in &reads {
        match calls[..r] {
            [.., "write", "flush_output"] => {}
            [.., "write", "flush_output", "wait", "flush_input"] => quiet += 1,
            _ => panic!("{:?}", &calls[..r]),
        }
    }
    // Only the consent question waits.
    assert_eq!(quiet, 1);
    assert_eq!(calls.iter().filter(|c| **c == "wait").count(), 1);
    let consent = term.out.find(&w(t::CONSENT_PROMPT)).unwrap();
    assert!(term.out[consent..].starts_with(&format!("{}\n", w(t::CONSENT_PROMPT))));
}

/// What is typed while the consent question waits is dropped: a second
/// Enter of a double Enter at the question before does not send. A
/// question that does not wait reads it.
#[test]
fn input_typed_while_the_consent_question_waits_is_dropped() {
    // An Enter typed in the quiet time, then the end of input: nothing
    // sent.
    let mut lines: Vec<String> = answers("", &[]).iter().map(|s| s.to_string()).collect();
    lines.pop();
    lines.push(format!("{IN_QUIET}"));
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let mut term = FakeTerm::new(KEY, &refs);
    let mut ai = FakeAi::default();
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CANCELLED));
    assert!(ai.sent.is_empty());
    // An Enter in the quiet time, then n typed after it: declined.
    lines.push("n".to_string());
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let mut term = FakeTerm::new(KEY, &refs);
    let mut ai = FakeAi::default();
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::DECLINED));
    assert!(ai.sent.is_empty());
    // At a change, which does not wait, the same Enter is read: the
    // change is taken.
    let mut lines: Vec<String> = answers("", &[]).iter().map(|s| s.to_string()).collect();
    lines.push(format!("{IN_QUIET}"));
    lines.extend(["", "", ""].map(String::from));
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let mut term = FakeTerm::new(KEY, &refs);
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    bundle_of(&flow::run(&start(Language::En, None), &mut term, &mut ai));
    assert!(!ai.sent.is_empty());
}

#[test]
fn the_refusal_sentence_does_not_vouch_for_the_code() {
    assert!(t::REFUSED_SENTENCE.contains("checked for form only"));
    assert!(!t::REFUSED_SENTENCE.contains("fixed text of pezate"));
}

#[test]
fn the_marked_line_limit_is_the_root_screens() {
    assert_eq!(pezate_config_diff::MAX_MARKED_LINES, 20);
    assert!(t::TOO_MANY_MARKS_LINE.contains(&format!(
        "More than {} marked lines",
        pezate_config_diff::MAX_MARKED_LINES
    )));
}

#[test]
fn the_key_prompt_is_written_with_echo_off() {
    let mut term = FakeTerm::new(KEY, &answers("n", &[]));
    flow::run(
        &start(Language::En, None),
        &mut term,
        &mut FakeAi::default(),
    );
    // FakeTerm::write never saw it: only read_secret wrote it.
    assert_eq!(term.out.matches(&w(t::KEY_PROMPT)).count(), 1);
}

#[test]
fn env_ok_takes_path_and_term_only() {
    use std::ffi::OsString;
    let v = |n: &[&str]| n.iter().map(OsString::from).collect::<Vec<_>>();
    assert!(real::env_ok(&v(&[])));
    assert!(real::env_ok(&v(&["PATH"])));
    assert!(real::env_ok(&v(&["PATH", "TERM"])));
    for bad in [
        &["PATH", "LD_PRELOAD"][..],
        &["HOME"],
        &["path"],
        &["TERM", "GLIBC_TUNABLES"],
        &["PATH "],
    ] {
        assert!(!real::env_ok(&v(bad)), "{bad:?}");
    }
}

/// The launcher's answer to `AINW`, as its own code sends it: exactly
/// one descriptor, a socket, close-on-exec. No descriptor, two, or one
/// that is not a socket, is refused.
#[test]
fn the_socket_to_a_new_ai_part_is_received_with_one_descriptor() {
    use pezate_setup_root::ctl;
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    let pair = || {
        let (a, b) = UnixStream::pair().unwrap();
        (OwnedFd::from(a), OwnedFd::from(b))
    };
    let soon = || std::time::Instant::now() + std::time::Duration::from_secs(5);
    let (root, front) = pair();
    let (ai_front, ai_other) = pair();
    pezate_setup_root::real::send_ai_socket(&root, &ai_front).unwrap();
    drop(ai_front);
    let got = real::receive_ai_socket(front.as_fd(), soon()).unwrap();
    let fl = rustix::io::fcntl_getfd(&got).unwrap();
    assert!(fl.contains(rustix::io::FdFlags::CLOEXEC));
    rustix::io::write(&got, b"x").unwrap();
    let mut one = [0u8; 1];
    rustix::io::read(&ai_other, &mut one).unwrap();
    assert_eq!(&one, b"x");
    // Without a descriptor, with two, with one that is not a socket.
    let null = OwnedFd::from(std::fs::File::open("/dev/null").unwrap());
    let (x, _) = pair();
    let (y, _) = pair();
    let cases: Vec<Vec<std::os::fd::BorrowedFd<'_>>> =
        vec![vec![], vec![x.as_fd(), y.as_fd()], vec![null.as_fd()]];
    for fds in cases {
        let (root, front) = pair();
        let msg = ctl::header(ctl::AI_SOCKET, 0).unwrap();
        let mut space = [0u8; rustix::cmsg_space!(ScmRights(2))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        if !fds.is_empty() {
            assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        }
        rustix::net::sendmsg(
            &root,
            &[std::io::IoSlice::new(&msg)],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        assert_eq!(
            real::receive_ai_socket(front.as_fd(), soon()).unwrap_err(),
            FrameError::Protocol,
            "{}",
            fds.len()
        );
    }
    // Another frame in its place is refused; nothing comes: the wait
    // ends at the deadline.
    let (root, front) = pair();
    let mut w = std::fs::File::from(root.try_clone().unwrap());
    ctl::write_frame(&mut w, ctl::FACTS, b"x").unwrap();
    assert!(real::receive_ai_socket(front.as_fd(), soon()).is_err());
    let (_root, front) = pair();
    let now = std::time::Instant::now();
    assert!(
        real::receive_ai_socket(front.as_fd(), now + std::time::Duration::from_millis(50)).is_err()
    );
}

/// `renew` closes the socket to the old AI part first (it reads the end
/// of the stream), asks the launcher with `AINW` on the control socket,
/// and then sends on the socket the launcher gave. At most
/// `AI_RENEW_MAX` times; after that nothing is asked.
#[test]
fn renew_closes_the_old_ai_socket_and_takes_the_new_one() {
    use pezate_setup_root::ctl;
    let pair = || {
        let (a, b) = UnixStream::pair().unwrap();
        (OwnedFd::from(a), OwnedFd::from(b))
    };
    let (ai_front, ai_old) = pair();
    let (root, ctl_front) = pair();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut ai = real::AiSocket::with_launcher(ai_front, end, ctl_front);
    assert!(ai.can_renew());
    let launcher = std::thread::spawn(move || {
        let mut others = Vec::new();
        for _ in 0..crate::AI_RENEW_MAX {
            let mut r = std::fs::File::from(root.try_clone().unwrap());
            let (tag, p) = ctl::read_frame(&mut r, &[ctl::AI_AGAIN]).unwrap();
            assert_eq!(tag, ctl::AI_AGAIN);
            assert!(p.as_ref().is_empty());
            let (new_front, new_other) = pair();
            pezate_setup_root::real::send_ai_socket(&root, &new_front).unwrap();
            others.push(new_other);
        }
        (root, others)
    });
    ai.send(frame::AI_MODEL, b"m").unwrap();
    ai.finish_sending().unwrap();
    ai.renew().unwrap();
    // The old AI part's socket was closed: it reads its request and
    // then the end of the stream.
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(ai_old), &mut got).unwrap();
    assert_eq!(got, b"AMOD\0\0\0\x01m");
    assert!(ai.answer_by.is_none());
    ai.send(frame::AI_MODEL, b"n").unwrap();
    ai.finish_sending().unwrap();
    for _ in 1..crate::AI_RENEW_MAX {
        assert!(ai.can_renew());
        ai.renew().unwrap();
    }
    let (root, others) = launcher.join().unwrap();
    let mut got = Vec::new();
    std::io::Read::read_to_end(
        &mut std::fs::File::from(others[0].try_clone().unwrap()),
        &mut got,
    )
    .unwrap();
    assert_eq!(got, b"AMOD\0\0\0\x01n");
    // The limit: no more, and nothing more goes to the launcher.
    assert!(!ai.can_renew());
    assert!(ai.renew().is_err());
    rustix::net::shutdown(&root, rustix::net::Shutdown::Write).unwrap();
    drop(ai);
    let mut rest = Vec::new();
    std::io::Read::read_to_end(&mut std::fs::File::from(root), &mut rest).unwrap();
    assert!(rest.is_empty(), "{rest:?}");
    // Without a launcher there is no way to ask.
    let (a, _b) = pair();
    let mut alone = real::AiSocket::new(a, end);
    assert!(!alone.can_renew());
    assert!(alone.renew().is_err());
}

#[test]
fn hello_with_one_or_three_descriptors_is_refused() {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};
    let pair = || {
        let (a, b) = UnixStream::pair().unwrap();
        (OwnedFd::from(a), OwnedFd::from(b))
    };
    for n in [1usize, 3] {
        let (root, front) = pair();
        let extra: Vec<(OwnedFd, OwnedFd)> = (0..n).map(|_| pair()).collect();
        let fds: Vec<std::os::fd::BorrowedFd<'_>> = extra.iter().map(|(a, _)| a.as_fd()).collect();
        let payload = b"pezate-setup-ctl/1 lang=en";
        let mut msg = frame::header(frame::HELLO, payload.len()).unwrap().to_vec();
        msg.extend_from_slice(payload);
        let mut space = [0u8; rustix::cmsg_space!(ScmRights(3))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        rustix::net::sendmsg(
            &root,
            &[std::io::IoSlice::new(&msg)],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .unwrap();
        assert_eq!(
            real::receive_hello(front.as_fd()).unwrap_err(),
            FrameError::Protocol,
            "{n} descriptors"
        );
    }
}

#[test]
fn no_ai_client_and_no_openssl_are_linked() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates = here.parent().unwrap();
    let lock: toml::Table = std::fs::read_to_string(crates.parent().unwrap().join("Cargo.lock"))
        .unwrap()
        .parse()
        .unwrap();
    let packages = lock["package"].as_array().unwrap();
    // The normal dependencies of a crate: from its own manifest for a
    // workspace crate (Cargo.lock lists a workspace crate's
    // dev-dependencies too), from Cargo.lock for a registry crate (which
    // lists no dev-dependencies).
    let deps_of = |name: &str| -> Vec<String> {
        let manifest = crates.join(name).join("Cargo.toml");
        if manifest.exists() {
            let doc: toml::Table = std::fs::read_to_string(manifest).unwrap().parse().unwrap();
            return doc
                .get("dependencies")
                .and_then(|d| d.as_table())
                .map(|t| t.keys().cloned().collect())
                .unwrap_or_default();
        }
        packages
            .iter()
            .filter(|p| p["name"].as_str() == Some(name))
            .flat_map(|p| {
                p.get("dependencies")
                    .and_then(|d| d.as_array())
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|d| d.as_str().map(|s| s.split(' ').next().unwrap().to_string()))
            .collect()
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut todo = vec!["pezate-setup-front".to_string()];
    while let Some(n) = todo.pop() {
        if seen.insert(n.clone()) {
            todo.extend(deps_of(&n));
        }
    }
    assert!(seen.contains("pezate-setup-proposal"));
    assert!(seen.contains("sha2"));
    for banned in [
        "pezate-ai-client",
        "pezate-setup-ai",
        "openssl",
        "openssl-sys",
        "pezate-notify",
        "pezate-ipc",
        "pezate-exec",
    ] {
        assert!(!seen.contains(banned), "{banned}");
    }
}

/// The names of the `pub const NAME: &str` items in `text`, in order.
fn const_str_names(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim_start().strip_prefix("pub const "))
        .filter_map(|l| l.split_once(": &str"))
        .map(|(name, _)| name.to_string())
        .collect()
}

/// The names listed in the `pub const ALL: &[&str] = &[ ... ];` block
/// of `text`.
fn all_names(text: &str) -> Vec<String> {
    let start = text.find("pub const ALL: &[&str] = &[").unwrap();
    let body = &text[start..];
    let body = &body[body.find('[').unwrap() + 1..];
    let body = &body[body.find('[').unwrap() + 1..body.find("];").unwrap()];
    body.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[test]
fn every_fixed_text_and_stop_code_is_in_its_list() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/texts.rs"),
    )
    .unwrap();
    let (texts, codes) = text.split_once("pub mod stop").unwrap();
    for part in [texts, codes] {
        let mut declared = const_str_names(part);
        let mut listed = all_names(part);
        assert!(!declared.is_empty());
        declared.sort();
        listed.sort();
        assert_eq!(declared, listed);
    }
    assert_eq!(t::ALL.len(), const_str_names(texts).len());
    assert_eq!(t::stop::ALL.len(), const_str_names(codes).len());
}

// ------------------------------------------------------------ protection level

use pezate_config::{Declaration, ProtectionLevel};

/// The level in the bundle's `config_toml`.
fn bundle_level(o: &Outcome) -> Declaration {
    let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(o).as_ref()).unwrap();
    pezate_config::parse(b.config_toml.as_bytes())
        .unwrap()
        .host
        .protection_level
}

/// Run the dialogue on the facts of [`inspector_output_for`] with
/// `level` typed at the level's question (no level declared) and every
/// change taken as it comes.
fn run_with_level(btrfs: bool, snapper: bool, level: &[&str]) -> (FakeTerm, FakeAi, Outcome) {
    let mut lines = vec![OTHER, ENDPOINT, MODEL];
    lines.extend_from_slice(level);
    lines.extend_from_slice(&["y", "", "", "", ""]);
    let mut term = FakeTerm::new(KEY, &lines);
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let s = Start {
        facts: inspector_output_for(btrfs, snapper),
        ..start(Language::En, None)
    };
    let o = flow::run(&s, &mut term, &mut ai);
    (term, ai, o)
}

#[test]
fn the_levels_offered_follow_the_three_fact_cases() {
    use ProtectionLevel::{Pl0, Pl1, Pl2, Pl3};
    let note0 = format!("{}\n", w(&format!("     {}", t::LEVEL_NOT_BTRFS)));
    // (btrfs, snapper, the levels in their numbers, the prompt, the
    // line under Protect-0, the line under the choices).
    type Case = (
        bool,
        bool,
        &'static [ProtectionLevel],
        &'static str,
        bool,
        bool,
    );
    let cases: [Case; 4] = [
        (
            true,
            true,
            &[Pl0, Pl1, Pl2, Pl3],
            t::LEVEL_PROMPT_4,
            false,
            false,
        ),
        (
            true,
            false,
            &[Pl0, Pl2, Pl3],
            t::LEVEL_PROMPT_3,
            false,
            true,
        ),
        (
            false,
            true,
            &[Pl0, Pl2, Pl3],
            t::LEVEL_PROMPT_3,
            true,
            false,
        ),
        (
            false,
            false,
            &[Pl0, Pl2, Pl3],
            t::LEVEL_PROMPT_3,
            true,
            false,
        ),
    ];
    for (btrfs, snapper, levels, prompt, not_btrfs, no_snapper) in cases {
        for (i, want) in levels.iter().enumerate() {
            let n = (i + 1).to_string();
            let (term, _, o) = run_with_level(btrfs, snapper, &[&n]);
            assert_eq!(
                bundle_level(&o),
                Declaration::Declared(*want),
                "{btrfs} {snapper} {n}"
            );
            let out = &term.out;
            // The heading, then exactly the offered levels, numbered
            // from 1, each its name and under it what it is, an empty
            // line between them, then the prompt with the right range.
            let mut menu = format!(
                "\n== Protection level ==\n\n{}\n\n{}\n",
                w(t::LEVEL_HEADER),
                w(t::LEVEL_NOT_AI)
            );
            for (k, l) in levels.iter().enumerate() {
                menu.push_str(&format!("\n  {}) {}\n", k + 1, l.public_name()));
                let what = flow::level_description_in(pezate_i18n::Lang::En, *l);
                menu.push_str(&format!("{}\n", w(&format!("     {what}"))));
                if k == 0 && not_btrfs {
                    menu.push_str(&note0);
                }
            }
            if no_snapper {
                menu.push_str(&format!("\n{}\n", w(t::LEVEL_NO_SNAPPER)));
            }
            menu.push('\n');
            menu.push_str(prompt);
            assert!(out.contains(&menu), "{btrfs} {snapper}\n{out}");
            assert_eq!(out.matches(&w(t::LEVEL_HEADER)).count(), 1);
            assert_eq!(out.contains(&note0), not_btrfs);
            assert_eq!(out.contains(&w(t::LEVEL_NO_SNAPPER)), no_snapper);
            assert!(!out.contains(&w(t::LEVEL_BAD)));
            // Protect-1 only where it is offered.
            assert_eq!(out.contains(") Protect-1\n"), levels.contains(&Pl1));
            // After the model, before the consent.
            let at = |s: &str| out.find(s).unwrap();
            assert!(at(t::MODEL_PROMPT) < at(&w(t::LEVEL_HEADER)));
            assert!(at(prompt) < at(t::CONSENT_HEADER));
        }
    }
    // The exact lines of the four choices.
    assert_eq!(
        flow::level_line(Pl0),
        "Protect-0: a test machine, where a problem affects nobody. pezate applies changes here."
    );
    assert_eq!(
        flow::level_line(Pl1),
        "Protect-1: your own machine, where a problem affects only you. pezate applies changes \
         here."
    );
    assert_eq!(
        flow::level_line(Pl2),
        "Protect-2: other people depend on this server. pezate does not apply changes here in \
         this version: it collects advisories and reports only."
    );
    assert_eq!(
        flow::level_line(Pl3),
        "Protect-3: critical or regulated. pezate does not apply changes here in this version: \
         it collects advisories and reports only."
    );
}

#[test]
fn the_level_lines_are_the_root_screens_words() {
    use pezate_config_apply::from_setup as root;
    for l in pezate_plan_model::protection_level::ALL {
        assert_eq!(flow::level_line(*l), root::level_note(*l), "{l:?}");
    }
    assert_eq!(t::LEVEL_APPLIES, root::LEVEL_APPLIES);
    assert_eq!(t::LEVEL_DOES_NOT_APPLY, root::LEVEL_DOES_NOT_APPLY);
    assert_eq!(flow::LEVEL_KEY, root::SETUP_PERSON_CHOSEN[0]);
    assert_eq!(root::SETUP_PERSON_CHOSEN.len(), 1);
}

#[test]
fn enter_out_of_range_and_other_answers_are_asked_again_then_end() {
    for bad in [
        &["", "5", "x"][..],
        &["0", " 1", "1 "],
        &["01", "+1", "Protect-0"],
        &["PL0", "one", "-1"],
    ] {
        let (term, ai, o) = run_with_level(true, true, bad);
        assert!(
            matches!(o, Outcome::Stop(c) if c == stop::TOO_MANY_TRIES),
            "{bad:?}"
        );
        assert_eq!(term.out.matches(&w(t::LEVEL_BAD)).count(), 3, "{bad:?}");
        assert_eq!(term.out.matches(t::LEVEL_PROMPT_4).count(), 3);
        assert!(term.out.contains(&w(t::TOO_MANY_TRIES_LINE)));
        assert!(!term.out.contains(&w(t::CONSENT_HEADER)));
        assert!(ai.sent.is_empty() && !ai.finished);
    }
    // Where three levels are offered, 4 is out of range; two refused
    // answers then a good one go on.
    let (term, _, o) = run_with_level(false, false, &["4", "", "3"]);
    assert_eq!(
        bundle_level(&o),
        Declaration::Declared(ProtectionLevel::Pl3)
    );
    assert_eq!(term.out.matches(&w(t::LEVEL_BAD)).count(), 2);
    // The end of input at the question ends the setup, nothing sent.
    let mut term = FakeTerm::new(KEY, &[OTHER, ENDPOINT, MODEL]);
    let mut ai = FakeAi::default();
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CANCELLED));
    assert!(term.out.contains(t::LEVEL_PROMPT_4));
    assert!(ai.sent.is_empty());
}

#[test]
fn the_chosen_level_is_in_the_bundles_config_toml() {
    let (_, _, o) = run_with_level(true, true, &["2"]);
    let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(&o).as_ref()).unwrap();
    assert!(b.config_toml.contains("[host]\n"), "{}", b.config_toml);
    assert!(
        b.config_toml.contains("protection_level = \"PL1\"\n"),
        "{}",
        b.config_toml
    );
    root_accepts(bundle_of(&o), None, "en");
    // Each level of each case passes the root writer's check of the
    // level against the offer from the same facts.
    for (btrfs, snapper) in [(true, true), (true, false), (false, false)] {
        let n = if btrfs && snapper { 4 } else { 3 };
        for k in 1..=n {
            let (_, _, o) = run_with_level(btrfs, snapper, &[&k.to_string()]);
            let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(&o).as_ref()).unwrap();
            let proposed = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
            let offer =
                pezate_config::level_offer::level_offer(pezate_config::level_offer::LevelFacts {
                    root_is_btrfs: btrfs,
                    snapper_installed: snapper,
                });
            pezate_config_apply::from_setup::check_person_chosen(
                None,
                None,
                &proposed,
                b.config_toml.as_bytes(),
                &offer,
            )
            .unwrap();
        }
    }
    // The diff handed over shows the level's line.
    let (term, _, _) = run_with_level(true, true, &["3"]);
    let after = &term.out[term.out.find(&w(t::RESULT_HEADER)).unwrap()..];
    assert!(after.contains("\n+ host.protection_level PL2\n"), "{after}");
}

/// After the legend, one line says why the protection level's line
/// carries [LOWER], only when that line will be shown with it.
#[test]
fn the_level_lower_line_follows_the_legend_only_with_a_lowered_level() {
    let last = t::MARK_LEGEND[t::MARK_LEGEND.len() - 1];
    // Protect-0 and Protect-1 (numbers 1 and 2): after the legend, and the
    // difference holds the level's line with [LOWER].
    for n in ["1", "2"] {
        let (term, _, o) = run_with_level(true, true, &[n]);
        bundle_of(&o);
        let out = &term.out;
        let shown = format!(
            "{}\n\n{}\n\nChange 1 of 4:",
            w(last),
            w(t::MARK_LEVEL_LOWER)
        );
        assert_eq!(out.matches(&shown).count(), 1, "{out}");
        assert_eq!(out.matches(&w(t::MARK_LEVEL_LOWER)).count(), 1);
        let after = &out[out.find(&w(t::RESULT_HEADER)).unwrap()..];
        assert!(after.contains(" [LOWER]\n") && after.contains("host.protection_level"));
    }
    // Protect-2 (number 3): its line has no mark, so no such line.
    let (term, _, _) = run_with_level(true, true, &["3"]);
    assert!(term.out.contains(t::MARK_LEGEND[0]));
    assert!(!term.out.contains(&w(t::MARK_LEVEL_LOWER)), "{}", term.out);
    // A declared level: no level line at all, so no such line.
    let current = b"[host]\nprotection_level = \"PL1\"\n";
    let mut term = FakeTerm::new(KEY, &[OTHER, ENDPOINT, MODEL, "y", "", "", "", ""]);
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    bundle_of(&flow::run(
        &start(Language::En, Some(current)),
        &mut term,
        &mut ai,
    ));
    assert!(term.out.contains(t::MARK_LEGEND[0]));
    assert!(!term.out.contains(&w(t::MARK_LEVEL_LOWER)));
    // It names the level below which the mark shows, not "always".
    assert_eq!(
        t::MARK_LEVEL_LOWER,
        "The protection level line carries [LOWER] when the level you chose is below \
         Protect-2, the level pezate assumes when none is declared; it is always asked on \
         its own."
    );
    // In every language it keeps [LOWER] and Protect-2 and never starts
    // with "AI>".
    for lang in Lang::ALL {
        let l = t::tr(lang, t::MARK_LEVEL_LOWER);
        assert!(l.contains("[LOWER]"), "{lang:?}");
        assert!(l.contains("Protect-2"), "{lang:?}");
        assert!(!l.trim_start().starts_with("AI>"), "{lang:?}");
    }
}

#[test]
fn a_declared_level_is_kept_with_one_line_and_no_question() {
    for (code, name) in [("PL0", "Protect-0"), ("PL3", "Protect-3")] {
        let current = format!("[host]\nprotection_level = \"{code}\"\n");
        let mut term = FakeTerm::new(KEY, &[OTHER, ENDPOINT, MODEL, "y", "", "", "", ""]);
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        let o = flow::run(
            &start(Language::En, Some(current.as_bytes())),
            &mut term,
            &mut ai,
        );
        let level = ProtectionLevel::parse(code).unwrap();
        assert_eq!(bundle_level(&o), Declaration::Declared(level));
        let line = format!(
            "\n== Protection level ==\n\n{}\n",
            w(&format!(
                "Protection level: {name}, as declared in /etc/pezate/pezate.toml; the setup keeps it."
            ))
        );
        assert_eq!(term.out.matches(&line).count(), 1, "{}", term.out);
        assert!(!term.out.contains(&w(t::LEVEL_HEADER)));
        assert!(!term.out.contains(t::LEVEL_PROMPT_4));
        assert!(!term.out.contains(t::LEVEL_PROMPT_3));
        let at = |s: &str| term.out.find(s).unwrap();
        assert!(at(t::MODEL_PROMPT) < at(&line) && at(&line) < at(t::CONSENT_HEADER));
        // Unchanged, so no line of the level in the diff handed over.
        let after = &term.out[at(t::RESULT_HEADER)..];
        assert!(!after.contains("host.protection_level"), "{after}");
        root_accepts(bundle_of(&o), Some(current.as_bytes()), "en");
    }
}

#[test]
fn an_invalid_declared_level_stops_before_the_key() {
    for value in ["\"pl1\"", "\"Protect-1\"", "1", "\"PL4\""] {
        let current = format!("[host]\nprotection_level = {value}\n");
        let mut term = FakeTerm::new(KEY, &answers("y", &["", "", ""]));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        let o = flow::run(
            &start(Language::En, Some(current.as_bytes())),
            &mut term,
            &mut ai,
        );
        assert!(
            matches!(o, Outcome::Stop(c) if c == stop::PROTECTION_LEVEL_INVALID),
            "{value}: {o:?}"
        );
        assert!(term
            .out
            .contains(&format!("{}\n", w(t::LEVEL_INVALID_LINE))));
        assert!(!term.out.contains(&w(t::KEY_PROMPT)));
        assert!(!term.out.contains(&w(t::LEVEL_HEADER)));
        assert!(ai.sent.is_empty() && !ai.finished);
    }
    assert_eq!(
        t::LEVEL_INVALID_LINE,
        "The protection level in /etc/pezate/pezate.toml is not one of \"PL0\", \"PL1\", \
         \"PL2\" or \"PL3\". Fix that line by hand, then run pezate again."
    );
    assert!(pezate_setup_root::ctl::reason_ok(
        stop::PROTECTION_LEVEL_INVALID.as_bytes()
    ));
}

#[test]
fn the_level_is_never_sent_to_the_ai_part() {
    // The frames to the AI part are the same whatever level is chosen,
    // and the facts are the inspector's bytes, unchanged.
    let (_, first, _) = run_with_level(true, true, &["1"]);
    for n in ["2", "3", "4"] {
        let (_, ai, _) = run_with_level(true, true, &[n]);
        assert_eq!(ai.sent, first.sent, "{n}");
    }
    let raw = inspector_output();
    let facts_frame = first
        .sent
        .iter()
        .find(|(tag, _)| *tag == frame::AI_FACTS)
        .unwrap();
    assert_eq!(facts_frame.1, raw[..raw.len() - 1]);
    for (tag, p) in &first.sent {
        for word in [&b"Protect-"[..], b"protection_level", b"PL0", b"PL1"] {
            assert!(!contains(p, word), "{tag:?}");
        }
    }
    // A declared level is not sent either.
    let current = b"[host]\nprotection_level = \"PL1\"\n";
    let mut term = FakeTerm::new(KEY, &[OTHER, ENDPOINT, MODEL, "y", "", "", "", ""]);
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    flow::run(&start(Language::En, Some(current)), &mut term, &mut ai);
    assert_eq!(ai.sent, first.sent);
}

#[test]
fn the_ai_cannot_propose_the_level() {
    let p = r#"{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{"field":"host.protection_level","op":"set","value":"PL0","reason":"r"}],"summary":"s"}"#;
    let mut term = FakeTerm::new(KEY, &answers("y", &["y"]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, p.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::PROPOSAL_INVALID));
}

#[test]
fn the_asked_lines_are_counted_as_the_root_writer_counts_them() {
    use pezate_config_apply::from_setup as root;
    let defaults = pezate_config::parse(b"").unwrap();
    let with = |n: usize, level: Declaration| {
        let mut c = defaults.clone();
        c.allow.packages = (0..n).map(|i| format!("p{i:02}")).collect();
        c.host.protection_level = level;
        c
    };
    use ProtectionLevel::{Pl0, Pl1, Pl2, Pl3};
    for n in [0, 1, 19, 20, 21] {
        for level in [
            Declaration::NotDeclared,
            Declaration::Declared(Pl0),
            Declaration::Declared(Pl1),
            Declaration::Declared(Pl2),
            Declaration::Declared(Pl3),
        ] {
            let d = pezate_config_diff::diff(Some(&defaults), &with(n, level)).unwrap();
            assert_eq!(
                flow::asked_count(&d),
                root::asked_count(&d),
                "{n} {level:?}"
            );
            let level_line = usize::from(level != Declaration::NotDeclared);
            assert_eq!(flow::asked_count(&d), n + level_line, "{n} {level:?}");
        }
    }
    // Protect-2 adds no mark but is still asked: 20 marked lines and the
    // level are over the limit, as on the root screen.
    let d =
        pezate_config_diff::diff(Some(&defaults), &with(20, Declaration::Declared(Pl2))).unwrap();
    assert_eq!(d.marked_count(), 20);
    assert!(flow::asked_count(&d) > pezate_config_diff::MAX_MARKED_LINES);
    // A level kept as declared is no line of the diff.
    let kept = with(0, Declaration::Declared(Pl3));
    let d = pezate_config_diff::diff(Some(&kept), &with(20, Declaration::Declared(Pl3))).unwrap();
    assert_eq!(flow::asked_count(&d), 20);
    assert_eq!(root::asked_count(&d), 20);
}

// ------------------------------------------------------------ the AI service

/// Run the dialogue with `lines` (the menu's answer first) and every
/// change taken as it comes.
fn run_lines(key: &str, lines: &[&str]) -> (FakeTerm, FakeAi, Outcome) {
    let mut term = FakeTerm::new(key, lines);
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    (term, ai, o)
}

/// The `[ai]` endpoint and model of the bundle's `config_toml`, and the
/// file itself.
fn bundle_ai(o: &Outcome) -> (Option<String>, String, String) {
    let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(o).as_ref()).unwrap();
    let cfg = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
    (cfg.ai.endpoint, cfg.ai.model, b.config_toml.clone())
}

#[test]
fn the_menu_and_its_texts_are_exact() {
    assert_eq!(t::SERVICE_HEADER, "Which AI service do you use?");
    assert_eq!(t::SERVICE_OPENAI, "  1) OpenAI");
    assert_eq!(t::SERVICE_ANTHROPIC, "  2) Anthropic (Claude)");
    assert_eq!(
        t::SERVICE_OTHER,
        "  3) Another service with an OpenAI-compatible Chat Completions API"
    );
    assert_eq!(t::SERVICE_PROMPT, "Number: ");
    assert_eq!(
        t::SERVICE_BAD,
        "That number is not accepted: type 1, 2 or 3."
    );
    assert_eq!(
        t::KEY_PROMPT_OPENAI,
        "API key for OpenAI (shown as * while you type; press Enter alone to stop and \
         configure pezate by hand instead): "
    );
    assert_eq!(
        t::KEY_PROMPT_ANTHROPIC,
        "API key for Anthropic (shown as * while you type; press Enter alone to stop and \
         configure pezate by hand instead): "
    );
    assert_eq!(
        t::KEY_PROMPT,
        "AI API key (shown as * while you type; press Enter alone to stop and configure \
         pezate by hand instead): "
    );
    assert_eq!(
        flow::Service::Anthropic.model_prompt(),
        "Model name [claude-sonnet-5-5] (press Enter to use it): "
    );
    assert_eq!(flow::Service::OpenAi.model_prompt(), "Model name: ");
    assert_eq!(flow::Service::Other.model_prompt(), "Model name: ");
    assert_eq!(flow::Service::OpenAi.default_model(), None);
    assert_eq!(flow::Service::Other.default_model(), None);
    assert_eq!(
        t::CHANGE_LATER_LINE,
        "To change these later, edit [ai] in /etc/pezate/pezate.toml and \
         /etc/pezate/ai.d/api-key, then run sudo pezate-config-apply."
    );
    // The menu as shown, before the key.
    let (term, _, _) = run_lines(KEY, &answers("n", &[]));
    let menu = format!(
        "\n\n== AI service ==\n\n{}\n\n{}\n{}\n{}\n\n{}3\n",
        t::SERVICE_HEADER,
        t::SERVICE_OPENAI,
        t::SERVICE_ANTHROPIC,
        t::SERVICE_OTHER,
        t::SERVICE_PROMPT
    );
    assert!(term.out.contains(&menu), "{}", term.out);
    let at = |s: &str| term.out.find(s).unwrap();
    assert!(at(&menu) < at(&w(t::KEY_PROMPT)));
}

#[test]
fn the_set_endpoints_pass_the_same_checks_as_a_typed_one() {
    for (endpoint, host) in [
        (crate::OPENAI_ENDPOINT, "api.openai.com"),
        (crate::ANTHROPIC_ENDPOINT, "api.anthropic.com"),
    ] {
        assert!(endpoint.starts_with("https://"));
        let e = pezate_config::ai::parse_endpoint(endpoint).unwrap();
        assert_eq!(e.host, host);
        assert_eq!(e.base_path, "/v1");
        assert_eq!(e.request_path(), "/v1/chat/completions");
        // The configuration's own check, as for a typed endpoint.
        let mut cfg = pezate_config::parse(b"").unwrap();
        cfg.ai.endpoint = Some(endpoint.to_string());
        cfg.ai.model = crate::ANTHROPIC_DEFAULT_MODEL.to_string();
        assert_eq!(pezate_config::ai::check(&cfg.ai).unwrap(), Some(e));
    }
    assert!(pezate_config::ai::model_name_ok(
        crate::ANTHROPIC_DEFAULT_MODEL
    ));
}

#[test]
fn openai_sets_its_endpoint_and_asks_the_model_without_a_default() {
    let (term, ai, o) = run_lines(KEY, &["1", MODEL, LEVEL, "y", "", "", "", ""]);
    let out = &term.out;
    let line = "Endpoint: https://api.openai.com/v1 (set for OpenAI)\n";
    assert_eq!(out.matches(line).count(), 1, "{out}");
    assert_eq!(out.matches(&w(t::KEY_PROMPT_OPENAI)).count(), 1);
    assert!(!out.contains(&w(t::KEY_PROMPT)));
    assert!(!out.contains(&w(t::KEY_PROMPT_ANTHROPIC)));
    assert!(!out.contains(&w(t::ENDPOINT_PROMPT)));
    assert!(!out.contains(&w(t::MODEL_DEFAULT_PROMPT_START)));
    // Choice, key, endpoint line, model, then the line on changing them.
    let at = |s: &str| out.find(s).unwrap();
    assert!(at(t::SERVICE_PROMPT) < at(&w(t::KEY_PROMPT_OPENAI)));
    assert!(at(&w(t::KEY_PROMPT_OPENAI)) < at(line));
    assert!(at(line) < at(t::MODEL_PROMPT));
    let later = format!("{MODEL}\n\n{}\n", w(t::CHANGE_LATER_LINE));
    assert!(at(&later) < at(&w(t::LEVEL_HEADER)));
    // The consent screen as for a typed endpoint.
    assert!(out.contains("Endpoint: https://api.openai.com/v1\n"));
    assert!(out.contains(&format!("{}api.openai.com\n", t::CONSENT_HOST)));
    assert!(out.contains(&format!("{}{MODEL}\n", t::CONSENT_MODEL)));
    // Sent and written as a typed endpoint is.
    assert_eq!(ai.sent[0].1, crate::OPENAI_ENDPOINT.as_bytes());
    let wire = ai.wire();
    let req = pezate_setup_ai::pipe::read_request(&mut &wire[..]).unwrap();
    assert_eq!(req.endpoint.host, "api.openai.com");
    assert_eq!(req.model, MODEL);
    let (endpoint, model, toml) = bundle_ai(&o);
    assert_eq!(endpoint.as_deref(), Some(crate::OPENAI_ENDPOINT));
    assert_eq!(model, MODEL);
    assert!(!toml.contains("provider"), "{toml}");
    root_accepts(bundle_of(&o), None, "en");
}

#[test]
fn anthropic_takes_its_default_model_on_enter() {
    let (term, ai, o) = run_lines(KEY, &["2", "", LEVEL, "y", "", "", "", ""]);
    let out = &term.out;
    let line = "Endpoint: https://api.anthropic.com/v1 (set for Anthropic)\n";
    assert_eq!(out.matches(line).count(), 1, "{out}");
    assert_eq!(out.matches(&w(t::KEY_PROMPT_ANTHROPIC)).count(), 1);
    assert!(!out.contains(&w(t::KEY_PROMPT)));
    assert!(!out.contains(&w(t::ENDPOINT_PROMPT)));
    let prompt = "Model name [claude-sonnet-5-5] (press Enter to use it): ";
    assert_eq!(out.matches(prompt).count(), 1);
    let at = |s: &str| out.find(s).unwrap();
    assert!(at(&w(t::KEY_PROMPT_ANTHROPIC)) < at(line) && at(line) < at(prompt));
    assert!(out.contains(&format!("{prompt}\n\n{}\n", w(t::CHANGE_LATER_LINE))));
    assert!(out.contains(&format!("{}api.anthropic.com\n", t::CONSENT_HOST)));
    assert!(out.contains("Model: claude-sonnet-5-5\n"));
    assert_eq!(ai.sent[0].1, crate::ANTHROPIC_ENDPOINT.as_bytes());
    assert_eq!(ai.sent[1].1, crate::ANTHROPIC_DEFAULT_MODEL.as_bytes());
    let (endpoint, model, toml) = bundle_ai(&o);
    assert_eq!(endpoint.as_deref(), Some(crate::ANTHROPIC_ENDPOINT));
    assert_eq!(model, crate::ANTHROPIC_DEFAULT_MODEL);
    assert!(!toml.contains("provider"), "{toml}");
    root_accepts(bundle_of(&o), None, "en");
}

#[test]
fn a_typed_model_overrides_the_anthropic_default_and_is_checked() {
    let (_, ai, o) = run_lines(KEY, &["2", "claude-other-2", LEVEL, "y", "", "", "", ""]);
    assert_eq!(ai.sent[1].1, b"claude-other-2");
    assert_eq!(bundle_ai(&o).1, "claude-other-2");
    // A typed name still passes the rule; Enter alone is not refused.
    let (term, ai, o) = run_lines(KEY, &["2", "bad model", "m\u{e9}", " "]);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::TOO_MANY_TRIES));
    assert_eq!(term.out.matches(&w(t::MODEL_BAD)).count(), 3);
    assert!(ai.sent.is_empty());
    let (term, _, o) = run_lines(KEY, &["2", "bad model", "", LEVEL, "y", "", "", "", ""]);
    assert_eq!(term.out.matches(&w(t::MODEL_BAD)).count(), 1);
    assert_eq!(bundle_ai(&o).1, crate::ANTHROPIC_DEFAULT_MODEL);
    // Enter alone has no default for OpenAI or another service.
    for choice in ["1", "3"] {
        let mut lines = vec![choice];
        if choice == "3" {
            lines.push(ENDPOINT);
        }
        lines.extend_from_slice(&["", "", ""]);
        let (term, ai, o) = run_lines(KEY, &lines);
        assert!(
            matches!(o, Outcome::Stop(c) if c == stop::TOO_MANY_TRIES),
            "{choice}"
        );
        assert_eq!(term.out.matches(&w(t::MODEL_PROMPT)).count(), 3);
        assert!(ai.sent.is_empty());
    }
}

#[test]
fn another_service_keeps_the_typed_endpoint_and_its_checks() {
    let (term, ai, o) = run_lines(KEY, &answers("y", &["", "", "", ""]));
    let out = &term.out;
    assert_eq!(out.matches(&w(t::KEY_PROMPT)).count(), 1);
    assert_eq!(out.matches(&w(t::ENDPOINT_PROMPT)).count(), 1);
    assert!(!out.contains(&w(t::ENDPOINT_SET_OPENAI)));
    assert!(!out.contains(&w(t::ENDPOINT_SET_ANTHROPIC)));
    let at = |s: &str| out.find(s).unwrap();
    // The endpoint first, so that the key is typed for it.
    assert!(at(&w(t::ENDPOINT_PROMPT)) < at(&w(t::KEY_PROMPT)));
    assert!(at(&w(t::KEY_PROMPT)) < at(t::MODEL_PROMPT));
    assert!(out.contains(&format!("{MODEL}\n\n{}\n", w(t::CHANGE_LATER_LINE))));
    assert_eq!(ai.sent[0].1, ENDPOINT.as_bytes());
    assert_eq!(bundle_ai(&o).0.as_deref(), Some(ENDPOINT));
    // The same refusals as before, with their codes; the set endpoints
    // are typed endpoints like any other here.
    let (term, _, o) = run_lines(
        KEY,
        &[
            OTHER,
            "https://ai.example.invalid/v1?x=1",
            "https://u@ai.example.invalid",
            "https://ai.example.invalid/v1/chat/completions",
        ],
    );
    assert!(matches!(o, Outcome::Stop(c) if c == stop::TOO_MANY_TRIES));
    for code in [
        pezate_config::ai::ENDPOINT_QUERY,
        pezate_config::ai::ENDPOINT_USERINFO,
        pezate_config::ai::ENDPOINT_FULL_PATH,
    ] {
        assert!(term.out.contains(&format!("{}{code}", t::ENDPOINT_BAD)));
    }
    let (_, ai, o) = run_lines(
        KEY,
        &[
            OTHER,
            crate::OPENAI_ENDPOINT,
            MODEL,
            LEVEL,
            "y",
            "",
            "",
            "",
            "",
        ],
    );
    assert_eq!(ai.sent[0].1, crate::OPENAI_ENDPOINT.as_bytes());
    assert_eq!(bundle_ai(&o).0.as_deref(), Some(crate::OPENAI_ENDPOINT));
}

#[test]
fn a_bad_number_is_asked_again_then_ends_before_the_key() {
    for bad in [
        &["", "4", "x"][..],
        &["0", " 1", "1 "],
        &["01", "OpenAI", "-1"],
    ] {
        let (term, ai, o) = run_lines(KEY, bad);
        assert!(
            matches!(o, Outcome::Stop(c) if c == stop::TOO_MANY_TRIES),
            "{bad:?}"
        );
        assert_eq!(term.out.matches(&w(t::SERVICE_BAD)).count(), 3, "{bad:?}");
        assert_eq!(term.out.matches(&w(t::SERVICE_PROMPT)).count(), 3);
        assert_eq!(term.out.matches(&w(t::SERVICE_HEADER)).count(), 1);
        assert!(term.out.contains(&w(t::TOO_MANY_TRIES_LINE)));
        assert_eq!(term.secrets.len(), 1, "the key was not read: {bad:?}");
        assert!(ai.sent.is_empty() && !ai.finished);
    }
    // Two refused answers, then a good one, go on.
    let (term, _, o) = run_lines(KEY, &["9", "", "2", "", LEVEL, "y", "", "", "", ""]);
    assert_eq!(term.out.matches(&w(t::SERVICE_BAD)).count(), 2);
    assert_eq!(bundle_ai(&o).1, crate::ANTHROPIC_DEFAULT_MODEL);
    // The end of input at the menu ends the setup.
    let (term, ai, o) = run_lines(KEY, &[]);
    assert!(matches!(o, Outcome::Stop(c) if c == stop::CANCELLED));
    assert_eq!(term.secrets.len(), 1);
    assert!(ai.sent.is_empty());
}

#[test]
fn the_key_prompt_follows_the_choice_and_the_key_is_never_shown() {
    for (choice, prompt) in [
        ("1", t::KEY_PROMPT_OPENAI),
        ("2", t::KEY_PROMPT_ANTHROPIC),
        ("3", t::KEY_PROMPT),
    ] {
        let mut lines = vec![choice];
        if choice == "3" {
            lines.push(ENDPOINT);
        }
        lines.extend_from_slice(&[MODEL, LEVEL, "v", "y", "y", "y", "y"]);
        let (term, ai, o) = run_lines(KEY, &lines);
        assert_eq!(term.out.matches(&w(prompt)).count(), 1, "{choice}");
        let others = [t::KEY_PROMPT_OPENAI, t::KEY_PROMPT_ANTHROPIC, t::KEY_PROMPT];
        for p in others.iter().filter(|p| **p != prompt) {
            assert!(!term.out.contains(&w(p)), "{choice}");
        }
        assert!(!term.out.contains(KEY) && !term.out.contains("CANARY"));
        for (tag, p) in &ai.sent {
            if *tag == frame::AI_KEY {
                assert_eq!(p, KEY.as_bytes());
            } else {
                assert!(!contains(p, KEY.as_bytes()), "{choice} {tag:?}");
            }
        }
        assert!(!format!("{o:?}").contains(KEY));
        // An empty key ends without the AI, whatever the choice, before
        // the endpoint is set (for 1 and 2); for 3 the endpoint was
        // asked before the key.
        let (term, ai, o) = run_lines("", &[choice, ENDPOINT, MODEL]);
        assert!(
            matches!(o, Outcome::Stop(c) if c == stop::NO_KEY),
            "{choice}"
        );
        assert!(term.out.contains(&w(t::NO_KEY_LINE)));
        assert_eq!(
            term.out.contains(&w(t::ENDPOINT_PROMPT)),
            choice == "3",
            "{choice}"
        );
        assert!(!term.out.contains(&w(t::ENDPOINT_SET_OPENAI)));
        assert!(!term.out.contains(&w(t::ENDPOINT_SET_ANTHROPIC)));
        assert!(ai.sent.is_empty());
    }
}

// ------------------------------------------------------------ languages

use pezate_i18n::Lang;

/// Each of the six tables has exactly the `front.` keys of
/// [`t::KEYED`]; in each translation the placeholders are those of the
/// English text, it does not start with "AI>", and the answer hints,
/// marks, paths and commands of [`t::VERBATIM`] appear as often as in
/// English.
#[test]
fn every_language_has_exactly_the_front_keys() {
    let errors = pezate_i18n::check_keyed("front.", t::KEYED, t::VERBATIM);
    assert!(errors.is_empty(), "{errors:#?}");
    for (_, english) in t::KEYED {
        assert!(
            t::ALL.contains(english)
                || t::FACT_LABELS.iter().any(|f| f.1 == *english)
                || *english == pezate_config_diff::NOTE_ALL_SECURITY
                || *english == t::MARK_LEGEND[0],
            "{english}"
        );
    }
}

/// No fixed text, in any of the seven languages, starts with "AI>".
#[test]
fn no_fixed_text_in_any_language_starts_with_the_ai_prefix() {
    for lang in Lang::ALL {
        for (_, english) in t::KEYED {
            let s = t::tr(lang, english);
            assert!(!s.trim_start().starts_with("AI>"), "{lang:?} {s}");
        }
        for l in flow::mark_legend(lang) {
            assert!(!l.trim_start().starts_with("AI>"), "{lang:?} {l}");
        }
    }
}

/// The templates give the bytes the joined constants gave in English.
#[test]
fn english_templates_join_as_before() {
    let en = Lang::En;
    let x = "X";
    assert_eq!(
        t::fill(en, t::ENDPOINT_BAD_CODE, &[("code", x)]),
        format!("{}{x}", t::ENDPOINT_BAD)
    );
    assert_eq!(
        t::fill(en, t::ENDPOINT_SET_OPENAI_LINE, &[("endpoint", x)]),
        format!("{}{x}{}", t::CONSENT_ENDPOINT, t::ENDPOINT_SET_OPENAI)
    );
    assert_eq!(
        t::fill(en, t::ENDPOINT_SET_ANTHROPIC_LINE, &[("endpoint", x)]),
        format!("{}{x}{}", t::CONSENT_ENDPOINT, t::ENDPOINT_SET_ANTHROPIC)
    );
    assert_eq!(
        t::fill(en, t::MODEL_DEFAULT_PROMPT, &[("model", x)]),
        format!(
            "{}{x}{}",
            t::MODEL_DEFAULT_PROMPT_START,
            t::MODEL_DEFAULT_PROMPT_END
        )
    );
    for (template, label, name) in [
        (t::CONSENT_ENDPOINT_LINE, t::CONSENT_ENDPOINT, "endpoint"),
        (t::CONSENT_HOST_LINE, t::CONSENT_HOST, "host"),
        (t::CONSENT_MODEL_LINE, t::CONSENT_MODEL, "model"),
        (t::REFUSED_CODE, t::REFUSED_LINE, "code"),
        (t::PROPOSAL_INVALID_CODE, t::PROPOSAL_INVALID_LINE, "code"),
        (t::ALREADY_IN_EFFECT_COUNT, t::ALREADY_IN_EFFECT, "count"),
        (t::CHECK_FAILED_CODE, t::CHECK_FAILED_LINE, "code"),
        (t::CONFIG_INVALID_CODE, t::CONFIG_INVALID_LINE, "code"),
    ] {
        assert_eq!(t::fill(en, template, &[(name, x)]), format!("{label}{x}"));
    }
    assert_eq!(
        t::fill(en, t::CHANGE_HEADING, &[("k", "1"), ("n", "3")]),
        format!("{}1{}3", t::CHANGE_LABEL, t::CHANGE_OF)
    );
    assert_eq!(
        t::fill(en, t::LEVEL_KEPT, &[("level", x)]),
        format!("{}{x}{}", t::LEVEL_KEPT_LABEL, t::LEVEL_KEPT_END)
    );
    assert_eq!(
        flow::now_proposed_labels(en),
        (t::CHANGE_NOW.to_string(), t::CHANGE_PROPOSED.to_string())
    );
    assert_eq!(flow::mark_legend(en), t::MARK_LEGEND);
}

/// The values of `now:` and `proposed:` start in the same column in
/// every language.
#[test]
fn now_and_proposed_values_line_up() {
    for lang in Lang::ALL {
        let (now, proposed) = flow::now_proposed_labels(lang);
        assert_eq!(
            pezate_i18n::width(&now),
            pezate_i18n::width(&proposed),
            "{lang:?} {now:?} {proposed:?}"
        );
        assert!(now.starts_with("  ") && now.ends_with(' '));
    }
}

/// The texts whose tables hold the English text in every language but
/// Japanese: the key prompts, which now say that the key is shown as
/// `*`.
const ENGLISH_BUT_JA: [&str; 3] = [t::KEY_PROMPT_OPENAI, t::KEY_PROMPT_ANTHROPIC, t::KEY_PROMPT];

/// The same dialogue in English and in each language: every keyed fixed
/// text that the English run shows is shown translated, and no longer
/// in English; the AI's lines and the values are the same.
#[test]
fn a_dialogue_in_another_language_shows_every_fixed_text_translated() {
    let run = |language: Language| {
        let mut lines = answers("v", &["y", "", "", "", ""]);
        if language == Language::Other {
            lines.insert(0, "Portuguese");
        }
        let mut term = FakeTerm::new(KEY, &lines);
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        let o = flow::run(&start(language, None), &mut term, &mut ai);
        bundle_of(&o);
        term.out
    };
    let english = run(Language::En);
    let languages = [
        Language::Zh,
        Language::Fr,
        Language::De,
        Language::Es,
        Language::Ja,
        Language::Ko,
    ];
    for language in languages {
        let lang = t::lang_of(language);
        let out = run(language);
        for (key, en) in t::KEYED {
            // Compared without white space: a text is wrapped where it
            // is shown, after its indentation.
            let bare = |x: &str| x.split_whitespace().collect::<String>();
            if en.contains('{') || !bare(&english).contains(&bare(en)) {
                continue;
            }
            // A text of the pages is not shown in this dialogue in
            // lines; a short one ("Send") is only part of another.
            if t::PAGES_ONLY.contains(en) {
                continue;
            }
            let shown = t::tr(lang, en);
            assert!(bare(&out).contains(&bare(shown)), "{lang:?} {key}");
            // The tables but Japanese hold the English text of the key
            // prompts until they are translated.
            if lang != pezate_i18n::Lang::Ja && ENGLISH_BUT_JA.contains(en) {
                assert_eq!(shown, *en, "{lang:?} {key}");
                continue;
            }
            // A short English text can be part of a longer one.
            if en.len() > 12 {
                assert!(
                    !bare(&out).contains(&bare(en)),
                    "{lang:?} {key} still in English"
                );
            }
        }
        for l in english.lines().filter(|l| l.starts_with("AI> ")) {
            assert!(out.contains(l), "{lang:?} {l}");
        }
        for l in out.lines() {
            if l.starts_with("AI>") {
                assert!(english.contains(l), "{lang:?} {l}");
            }
        }
        let heading = t::fill(lang, t::CHANGE_HEADING, &[("k", "1"), ("n", "4")]);
        assert!(
            out.contains(&format!("{heading}: [WIDEN] allow.units")),
            "{lang:?}"
        );
        let missing = t::tr(lang, t::DIFF_MISSING);
        assert!(out.contains(&w(missing)), "{lang:?}");
    }
    // `other` shows English, byte for byte after the name's question,
    // up to the diff (which holds the language's own lines).
    let other = run(Language::Other);
    let asked = format!(
        "{}\n\n{}Portuguese\n\n",
        t::step_heading(t::STEP_LANGUAGE),
        w(t::LANGUAGE_NAME_PROMPT)
    );
    let upto = |s: &str| s[..s.find(&w(t::RESULT_HEADER)).unwrap()].to_string();
    assert_eq!(upto(&other.replacen(&asked, "", 1)), upto(&english));
}

/// In every language a marked change is taken only for a lowercase
/// "y": "Y" or the language's word for yes leaves it out, and only "y"
/// sends the facts.
#[test]
fn enter_and_lowercase_y_only_proceed_in_every_language() {
    for language in Language::ALL.into_iter().filter(|l| *l != Language::Other) {
        for yes in ASK_AGAIN {
            // A marked change (allow.units, [WIDEN]) answered with `yes`,
            // then the end of input: it asks again, then stops; no bundle.
            let mut term = FakeTerm::new(KEY, &answers("y", &[yes]));
            let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
            let o = flow::run(&start(language, None), &mut term, &mut ai);
            assert!(
                matches!(o, Outcome::Stop(c) if c == stop::CANCELLED),
                "{language:?} {yes:?}"
            );
            // The consent answered with `yes`, then the end of input:
            // nothing is sent.
            let mut term = FakeTerm::new(KEY, &answers(yes, &[]));
            let mut ai = FakeAi::default();
            let o = flow::run(&start(language, None), &mut term, &mut ai);
            assert!(
                matches!(o, Outcome::Stop(c) if c == stop::CANCELLED),
                "{language:?}"
            );
            assert!(ai.sent.is_empty());
        }
        // Enter alone and lowercase y send and take the marked change.
        for yes in PROCEED {
            let mut term = FakeTerm::new(KEY, &answers(yes, &[yes, "", "", ""]));
            let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
            let o = flow::run(&start(language, None), &mut term, &mut ai);
            let b = pezate_config_apply::from_setup::parse_bundle(bundle_of(&o).as_ref()).unwrap();
            let cfg = pezate_config::parse(b.config_toml.as_bytes()).unwrap();
            assert!(
                cfg.allow.units.iter().any(|u| u == "nginx.service"),
                "{language:?}"
            );
        }
    }
}

/// The proposal screen in Japanese, printed with `--nocapture`.
#[test]
fn the_japanese_proposal_screen() {
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(Language::Ja, None), &mut term, &mut ai);
    bundle_of(&o);
    let out = &term.out;
    let from = out.find(t::tr(Lang::Ja, t::AI_LINES_NOTE)).unwrap();
    println!("{}", &out[from..]);
}

// ------------------------------------------------- the key, byte by byte

/// A byte-level terminal for [`crate::term::read_masked`]: the settings
/// are a label ("cooked" before, "key" while the key is read), the input
/// a list of bytes, then the end of input or an error.
struct FakeRaw {
    mode: &'static str,
    input: VecDeque<u8>,
    fail_read: bool,
    panic_read: bool,
    fail_restore: bool,
    out: Vec<u8>,
    modes_set: Vec<&'static str>,
}

impl FakeRaw {
    fn new(input: &[u8]) -> FakeRaw {
        FakeRaw {
            mode: "cooked",
            input: input.iter().copied().collect(),
            fail_read: false,
            panic_read: false,
            fail_restore: false,
            out: Vec::new(),
            modes_set: Vec::new(),
        }
    }

    /// What was written after the prompt.
    fn shown(&self) -> String {
        let out = String::from_utf8(self.out.clone()).unwrap();
        out.strip_prefix(PROMPT).unwrap().to_string()
    }
}

impl crate::term::RawTerm for FakeRaw {
    type Mode = &'static str;

    fn get_mode(&mut self) -> Result<&'static str, ()> {
        Ok(self.mode)
    }

    fn set_mode(&mut self, mode: &&'static str) -> Result<(), ()> {
        if self.fail_restore && *mode == "cooked" {
            return Err(());
        }
        self.mode = mode;
        self.modes_set.push(mode);
        Ok(())
    }

    fn key_mode(_: &&'static str) -> &'static str {
        "key"
    }

    fn next_byte(&mut self) -> Result<Option<u8>, ()> {
        assert_eq!(self.mode, "key", "read outside the key's settings");
        match self.input.pop_front() {
            Some(b) => Ok(Some(b)),
            None if self.panic_read => panic!("read failed"),
            None if self.fail_read => Err(()),
            None => Ok(None),
        }
    }

    fn put(&mut self, b: &[u8]) -> Result<(), ()> {
        self.out.extend_from_slice(b);
        Ok(())
    }
}

const PROMPT: &str = "Key: ";

fn masked(input: &[u8], max: usize) -> (Result<Option<Secret>, ()>, FakeRaw) {
    let mut f = FakeRaw::new(input);
    let got = crate::term::read_masked(&mut f, PROMPT, max);
    (got, f)
}

fn key_of(got: &Result<Option<Secret>, ()>) -> Vec<u8> {
    got.as_ref().unwrap().as_ref().unwrap().as_ref().to_vec()
}

#[test]
fn key_typed_or_pasted_gives_one_star_per_character() {
    // Typed byte by byte or pasted in one chunk: the fake hands bytes
    // over one at a time either way, as read(2) of one byte does.
    for input in [&b"abc\r"[..], &b"abc\n"[..], KEY.as_bytes()] {
        let (got, f) = masked(input, 512);
        let key = input
            .iter()
            .copied()
            .filter(|b| *b != b'\r' && *b != b'\n')
            .collect::<Vec<u8>>();
        assert_eq!(key_of(&got), key);
        assert_eq!(f.shown(), format!("{}\n", "*".repeat(key.len())));
        assert_eq!(f.mode, "cooked");
    }
    // A pasted key with bracketed-paste markers around it.
    let pasted = format!("\x1b[200~{KEY}\x1b[201~\r");
    let (got, f) = masked(pasted.as_bytes(), 512);
    assert_eq!(key_of(&got), KEY.as_bytes());
    assert_eq!(f.shown(), format!("{}\n", "*".repeat(KEY.len())));
    // Non-ASCII: one star per character, not per byte.
    let (got, f) = masked("a\u{e9}b\r".as_bytes(), 512);
    assert_eq!(key_of(&got), "a\u{e9}b".as_bytes());
    assert_eq!(f.shown(), "***\n");
}

#[test]
fn key_bytes_never_reach_the_screen() {
    let input = format!("{KEY}\x7f\x08zz\x15{KEY}\r");
    let (got, f) = masked(input.as_bytes(), 512);
    assert_eq!(key_of(&got), KEY.as_bytes());
    let out = String::from_utf8(f.out.clone()).unwrap();
    for b in KEY.bytes().filter(|b| !b"* \x08".contains(b)) {
        assert!(!out[PROMPT.len()..].contains(b as char), "{out:?}");
    }
    assert!(!out.contains("CANARY"));
}

#[test]
fn backspace_removes_one_character_and_its_star() {
    // At an empty line: nothing to erase, nothing written.
    for bs in [0x7fu8, 0x08] {
        let (got, f) = masked(&[bs, b'a', b'\r'], 512);
        assert_eq!(key_of(&got), b"a");
        assert_eq!(f.shown(), "*\n");
        let (got, f) = masked(&[b'a', b'b', bs, b'c', b'\r'], 512);
        assert_eq!(key_of(&got), b"ac");
        assert_eq!(f.shown(), "**\x08 \x08*\n");
    }
    // A multi-byte character goes whole.
    let (got, f) = masked("a\u{e9}\x7fb\r".as_bytes(), 512);
    assert_eq!(key_of(&got), b"ab");
    assert_eq!(f.shown(), "**\x08 \x08*\n");
}

#[test]
fn ctrl_u_erases_every_star() {
    let (got, f) = masked(b"abc\x15de\r", 512);
    assert_eq!(key_of(&got), b"de");
    assert_eq!(f.shown(), "***\x08 \x08\x08 \x08\x08 \x08**\n");
    let (got, f) = masked(b"\x15x\r", 512);
    assert_eq!(key_of(&got), b"x");
    assert_eq!(f.shown(), "*\n");
}

#[test]
fn control_bytes_and_escape_sequences_are_dropped() {
    // Tab, NUL, Ctrl-D after a character, arrows (CSI and SS3), a lone
    // ESC with its next byte, a CSI with parameters.
    let input = b"a\t\x00\x04b\x1b[A\x1bOD\x1bxc\x1b[1;5C\x1b[3~d\r";
    let (got, f) = masked(input, 512);
    assert_eq!(key_of(&got), b"abcd");
    assert_eq!(f.shown(), "****\n");
}

#[test]
fn stars_stop_at_the_maximum() {
    let (got, f) = masked(&[b'k'; 600], 8);
    // The end of input ends the line; one byte more than allowed is kept
    // so that the caller refuses the key.
    assert_eq!(key_of(&got).len(), 9);
    assert_eq!(f.shown(), "********\n");
    let (got, f) = masked(b"kkkkkkkkkk\x7f\x7f\x7fz\r", 8);
    // Ten typed, nine kept, eight stars: the first backspace removes
    // the byte past the maximum, which had no star.
    assert_eq!(key_of(&got), b"kkkkkkz");
    assert_eq!(f.shown(), "********\x08 \x08\x08 \x08*\n");
}

#[test]
fn ctrl_c_ctrl_d_and_the_end_stop_and_restore() {
    for input in [&b""[..], b"\x04", b"\x03", b"abc\x03", b"\x1b[200~ab\x03"] {
        let (got, f) = masked(input, 512);
        assert!(matches!(got, Ok(None)), "{input:?}");
        assert_eq!(f.mode, "cooked");
        assert_eq!(f.modes_set, ["key", "cooked"]);
        assert!(!f.shown().contains('a'));
    }
    // Enter alone: an empty key (the caller ends the setup with no_key).
    let (got, f) = masked(b"\r", 512);
    assert_eq!(key_of(&got), b"");
    assert_eq!(f.shown(), "\n");
}

#[test]
fn settings_are_restored_on_success_error_and_panic() {
    let (_, f) = masked(b"ab\r", 512);
    assert_eq!(f.modes_set, ["key", "cooked"]);
    let mut f = FakeRaw::new(b"ab");
    f.fail_read = true;
    assert!(crate::term::read_masked(&mut f, PROMPT, 512).is_err());
    assert_eq!(f.mode, "cooked");
    let mut f = FakeRaw::new(b"ab");
    f.panic_read = true;
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = crate::term::read_masked(&mut f, PROMPT, 512);
    }));
    assert!(r.is_err());
    assert_eq!(f.mode, "cooked");
    // The settings cannot be put back: an error, never the key.
    let mut f = FakeRaw::new(b"ab\r");
    f.fail_restore = true;
    assert!(crate::term::read_masked(&mut f, PROMPT, 512).is_err());
}

// --- the codes the launcher names after an AI refusal ----------------------

/// The launcher's closed list (`pezate_setup_root::aistop::AI_CODES`)
/// holds the strict reader's codes, all but the two only the writer side
/// gives, the AI part's own codes that can reach the `STOP` frame and
/// every code the AI client (its transport and its reader of the answer's
/// envelope) can give the AI part; it names nothing else of these kinds. Each one also fits the `STOP`
/// detail the front sends.
#[test]
fn the_stop_list_and_the_codes_the_ai_part_sends_agree() {
    use pezate_setup_proposal::codes;
    use pezate_setup_root::aistop::{known, AI_CODES};
    let writer_only = [codes::BASE_NOT_WRITABLE, codes::WRITE_MISMATCH];
    let mut from_reader: Vec<&str> = codes::ALL
        .iter()
        .copied()
        .filter(|c| !writer_only.contains(c))
        .collect();
    let mut listed: Vec<&str> = AI_CODES
        .iter()
        .map(|(c, _)| *c)
        .filter(|c| c.starts_with("proposal_"))
        .collect();
    from_reader.sort_unstable();
    listed.sort_unstable();
    assert_eq!(listed, from_reader);
    for c in writer_only {
        assert_eq!(known(c), None, "{c}");
    }
    let ai_part = [
        pezate_setup_ai::call::DEADLINE,
        pezate_setup_ai::call::CALLS_EXHAUSTED,
        pezate_setup_ai::call::ASK_REFUSED,
        pezate_setup_ai::call::ANSWER_HAS_KEY,
        pezate_setup_ai::call::REQUEST_TOO_LARGE,
        pezate_setup_ai::pipe::REQUEST_BAD,
        pezate_setup_ai::pipe::REQUEST_TIMEOUT_CODE,
        pezate_setup_ai::pipe::LANGUAGE_BAD,
        pezate_setup_ai::pipe::KEY_BAD,
        pezate_setup_ai::pipe::FACTS_BAD,
        pezate_setup_ai::call::UNREADABLE,
        pezate_setup_ai::ARGV_UNEXPECTED,
        pezate_setup_ai::ENV_UNEXPECTED,
        pezate_setup_ai::HARDEN_FAILED,
        pezate_setup_ai::NOT_SOCKET,
    ];
    let ai_client = {
        use pezate_ai_client::{chat, transport};
        [
            transport::AI_TLS_SETUP,
            transport::AI_RESOLVE_FAILED,
            transport::AI_RESOLVER_NOT_STUB,
            transport::AI_ADDRESS_REFUSED,
            transport::AI_CONNECT_FAILED,
            transport::AI_CONNECT_TIMEOUT,
            transport::AI_TLS_FAILED,
            transport::AI_SEND_FAILED,
            transport::AI_TIMEOUT,
            transport::AI_TIMEOUT_AFTER_SEND,
            transport::AI_BAD_RESPONSE,
            transport::AI_HEAD_TOO_LARGE,
            transport::AI_BODY_TOO_LARGE,
            transport::AI_CHUNKED_REFUSED,
            transport::AI_CONTENT_ENCODING,
            transport::AI_REDIRECT_REFUSED,
            transport::AI_UNAUTHORIZED,
            transport::AI_RATE_LIMITED,
            transport::AI_SERVER_ERROR,
            transport::AI_HTTP_STATUS,
            transport::AI_REQUEST_BAD_HEADER,
            chat::AI_RESPONSE_TOO_LARGE,
            chat::AI_RESPONSE_NOT_JSON,
            chat::AI_RESPONSE_TOO_DEEP,
            chat::AI_RESPONSE_DUPLICATE_KEY,
            chat::AI_RESPONSE_NOT_OBJECT,
            chat::AI_CHOICES_MISSING,
            chat::AI_CHOICES_MANY,
            chat::AI_CHOICE_BAD,
            chat::AI_MODEL_REFUSED,
            chat::AI_FINISH_REASON_BAD,
            chat::AI_ANSWER_TRUNCATED,
            chat::AI_FINISH_REASON,
            chat::AI_CONTENT_MISSING,
            chat::AI_CONTENT_BAD,
            chat::AI_USAGE_BAD,
        ]
    };
    // The HTTP codes come with a status of their own range.
    let status_of = |c: &str| match c {
        "ai_redirect_refused" => " status=302",
        "ai_unauthorized" => " status=401",
        "ai_http_status" => " status=404",
        "ai_rate_limited" => " status=429",
        "ai_server_error" => " status=503",
        _ => "",
    };
    for c in ai_part
        .iter()
        .chain(from_reader.iter())
        .chain(ai_client.iter())
    {
        let refusal = format!("{c}{}", status_of(c));
        assert!(known(c).is_some(), "{c} is not in the launcher's list");
        let d = frame::stop_detail(refusal.as_bytes()).unwrap();
        assert_eq!(d, format!("ai={refusal}"));
        assert!(frame::stop_detail_ok(&d), "{d}");
        let stop = format!("{} {d}", stop::AI_REFUSED);
        let got = pezate_setup_root::ctl::parse_stop(stop.as_bytes()).unwrap();
        assert_eq!(got.ai.map(|a| a.code), Some(*c));
    }
    // Every setup_ai_ code the launcher names is one of the AI part's,
    // and every ai_ code one of the AI client's.
    for (c, _) in AI_CODES.iter().filter(|(c, _)| c.starts_with("setup_ai_")) {
        assert!(ai_part.contains(c), "{c} is not a code of the AI part");
    }
    for (c, _) in AI_CODES.iter().filter(|(c, _)| c.starts_with("ai_")) {
        assert!(ai_client.contains(c), "{c} is not a code of the AI client");
    }
    // The lists above are pinned to the sources: a new code constant
    // there fails here until it is listed (and so named by the launcher).
    let pinned = |files: &[&str], prefix: &str, list: &[&str], count: usize| {
        let mut want: Vec<String> = files.iter().flat_map(|f| codes_in(f, prefix)).collect();
        let mut got: Vec<String> = list.iter().map(|c| c.to_string()).collect();
        want.sort_unstable();
        got.sort_unstable();
        assert_eq!(got, want, "{files:?}");
        assert_eq!(want.len(), count, "{files:?}");
    };
    let chat = "../pezate-ai-client/src/chat.rs";
    let transport = "../pezate-ai-client/src/transport.rs";
    pinned(&[chat], "ai_", &ai_client[21..], 15);
    pinned(&[transport], "ai_", &ai_client[..21], 21);
    pinned(
        &[
            "../pezate-setup-ai/src/lib.rs",
            "../pezate-setup-ai/src/call.rs",
            "../pezate-setup-ai/src/pipe.rs",
        ],
        "setup_ai_",
        &ai_part,
        15,
    );
}

/// The values of the `pub const NAME: &str = "<prefix>...";` lines of
/// `file` (relative to this crate's directory).
fn codes_in(file: &str, prefix: &str) -> Vec<String> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(file);
    let text = std::fs::read_to_string(&path).unwrap();
    text.lines()
        .map(str::trim)
        .filter(|l| l.starts_with("pub const "))
        .filter_map(|l| l.split_once(": &str = \"").map(|(_, v)| v))
        .filter_map(|v| v.strip_suffix("\";"))
        .filter(|v| v.starts_with(prefix))
        .map(str::to_string)
        .collect()
}

// --- the AI part asks once more ---------------------------------------------

#[test]
fn a_retry_notice_is_said_and_the_answer_after_it_is_used() {
    let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
    let mut ai = FakeAi {
        before: vec![(frame::AI_RETRY, Vec::new())],
        ..FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes())
    };
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    bundle_of(&o);
    assert_eq!(term.out.matches(&w(t::RETRY_LINE)).count(), 1);
    let asking = term.out.find(&w(t::ASKING_LINE)).unwrap();
    let retry = term.out.find(&w(t::RETRY_LINE)).unwrap();
    assert!(asking < retry);
    // Nothing more was sent to the AI part: the retry is its own.
    assert_eq!(ai.sent.len(), 5);

    // A refusal after the notice is shown as any refusal.
    let mut term = FakeTerm::new(KEY, &answers("y", &[]));
    let mut ai = FakeAi {
        before: vec![(frame::AI_RETRY, Vec::new())],
        ..FakeAi::answering(frame::AI_REFUSED, b"proposal_not_json")
    };
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(
        matches!(&o, Outcome::StopDetail(c, d) if *c == stop::AI_REFUSED && d == "ai=proposal_not_json"),
        "{o:?}"
    );
    assert!(term.out.contains(&w(t::RETRY_LINE)));

    // In Japanese, the line is the table's.
    let mut term = FakeTerm::new(KEY, &answers("y", &[]));
    let mut ai = FakeAi {
        before: vec![(frame::AI_RETRY, Vec::new())],
        ..FakeAi::answering(frame::AI_REFUSED, b"proposal_not_json")
    };
    let _ = flow::run(&start(Language::Ja, None), &mut term, &mut ai);
    let ja = pezate_i18n::tr(Lang::Ja, "front.ai_retry", t::RETRY_LINE);
    assert_ne!(ja, t::RETRY_LINE);
    assert!(term.out.contains(&w(ja)));
}

#[test]
fn a_second_retry_notice_is_not_an_answer() {
    let mut term = FakeTerm::new(KEY, &answers("y", &[]));
    let mut ai = FakeAi {
        before: vec![(frame::AI_RETRY, Vec::new()), (frame::AI_RETRY, Vec::new())],
        ..FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes())
    };
    let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
    assert!(
        matches!(o, Outcome::Stop(c) if c == stop::AI_FAILED),
        "{o:?}"
    );
    assert_eq!(term.out.matches(&w(t::RETRY_LINE)).count(), 1);
    // A notice with a payload is over the tag's limit.
    assert_eq!(frame::limit(frame::AI_RETRY), Some(0));
    assert_eq!(frame::AI_RETRY, pezate_setup_ai::pipe::RETRY);
}

#[test]
fn the_real_socket_waits_for_the_answer_until_the_first_end() {
    let (a, b) = UnixStream::pair().unwrap();
    let mut ai = real::AiSocket::new(
        OwnedFd::from(a),
        std::time::Instant::now() + std::time::Duration::from_secs(30),
    );
    let mut w = b;
    frame::write_frame(&mut w, frame::AI_RETRY, b"").unwrap();
    frame::write_frame(&mut w, frame::AI_REFUSED, b"proposal_not_json").unwrap();
    let (tag, p) = ai.receive().unwrap();
    assert_eq!((tag, p.as_ref()), (frame::AI_RETRY, &b""[..]));
    let first = ai.answer_by.unwrap();
    assert!(first <= ai.front_end);
    let (tag, p) = ai.receive().unwrap();
    assert_eq!(
        (tag, p.as_ref()),
        (frame::AI_REFUSED, &b"proposal_not_json"[..])
    );
    assert_eq!(ai.answer_by, Some(first));
}

// ------------------------------------------------------------ layout

/// A whole dialogue in `language` on a terminal of `cols` columns
/// (`None`: it does not tell): another service, the level, the consent
/// (with the exact bytes shown first), the three changes of [`PROPOSAL`]
/// and pezate's own, all taken.
fn layout_run(language: Language, cols: Option<usize>) -> FakeTerm {
    let mut term = FakeTerm::new(KEY, &answers("v", &["y", "", "", "", ""]));
    term.cols = cols;
    let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
    let o = flow::run(&start(language, None), &mut term, &mut ai);
    bundle_of(&o);
    term
}

/// The kind of each line of `term.out`: `H` a step's heading, `B` an
/// empty line, `Q` a question (all its lines and the answer), `A` a line
/// of the AI, `X` the exact bytes of the facts, `D` a line of a change
/// in the diff, `T` any other line of pezate's text.
fn kinds(term: &FakeTerm) -> Vec<(char, String)> {
    let out = &term.out;
    let exact = String::from_utf8(facts::strip(&inspector_output()).unwrap().to_vec()).unwrap();
    let mut v = Vec::new();
    let mut at = 0;
    for line in out.split_inclusive('\n') {
        let (start, end) = (at, at + line.len());
        at = end;
        let l = line.strip_suffix('\n').unwrap_or(line);
        let asked = term.asks.iter().any(|(s, e)| *s < end && *e >= start);
        let k = if l.is_empty() {
            'B'
        } else if asked {
            'Q'
        } else if l.starts_with("== ") && l.ends_with(" ==") {
            'H'
        } else if l.starts_with(t::AI_LINE_PREFIX) {
            'A'
        } else if l == exact {
            'X'
        } else if ["+ ", "~ ", "- "].iter().any(|p| l.starts_with(p)) {
            'D'
        } else {
            'T'
        };
        v.push((k, l.to_string()));
    }
    v
}

/// The steps of `term.out`, each its heading's name and the kinds of
/// its lines, one letter for each run of the same kind (but `B` and
/// `H`, one letter each).
fn skeleton(term: &FakeTerm) -> Vec<(String, String)> {
    let mut steps: Vec<(String, String)> = vec![("(title)".into(), String::new())];
    for (k, l) in kinds(term) {
        if k == 'H' {
            steps.push((l.clone(), String::new()));
        }
        let s = &mut steps.last_mut().unwrap().1;
        if !matches!(k, 'B' | 'H') && s.ends_with(k) {
            continue;
        }
        s.push(k);
    }
    steps
}

/// The layout of every step, the same in English and Japanese, on a
/// terminal of 80 and of 60 columns: the heading with an empty line
/// before and after it, an empty line between the blocks, an empty line
/// between the level's choices, an empty line before each question and
/// the AI's lines kept together under their note.
#[test]
fn every_step_has_its_heading_and_its_empty_lines() {
    let want: Vec<(&str, &str)> = vec![
        ("(title)", "TB"),
        // The question, the menu, the number; the key, the endpoint
        // (typed for another service), the model, then how to change
        // these later.
        ("== {service} ==", "HBTBTBQBQBQBQBTB"),
        // The level, why it is the person's, each choice (its name
        // and under it what it is), the question.
        ("== {level} ==", "HBTBTBTBTBTBTBQB"),
        // The consent: the paragraphs, the facts, the question; `v`
        // shows the exact bytes, then the question again; then the line
        // while the AI part works.
        ("== {consent} ==", "HBTBTBTBTBTBTBTBQTXTBQTB"),
        // The note and the AI's summary, the legend (its first line,
        // then its list), the level's line, each change (its heading and
        // values, the AI's reason, the question), pezate's own (its
        // heading and values, its two paragraphs, the question), the
        // result (the diff's change lines and its note) and the hand-off.
        (
            "== {changes} ==",
            "HBTABTBTBTBTABQBTABQBTABQBTBTBTBQBTDTDTBT",
        ),
    ];
    for language in [Language::En, Language::Ja] {
        let lang = t::lang_of(language);
        for cols in [Some(80), Some(60)] {
            let term = layout_run(language, cols);
            let got = skeleton(&term);
            let names = [
                ("{service}", t::STEP_SERVICE),
                ("{level}", t::STEP_LEVEL),
                ("{consent}", t::STEP_CONSENT),
                ("{changes}", t::STEP_CHANGES),
            ];
            let want: Vec<(String, String)> = want
                .iter()
                .map(|(h, k)| {
                    let mut h = h.to_string();
                    for (p, n) in names {
                        h = h.replace(p, t::tr(lang, n));
                    }
                    (h, k.to_string())
                })
                .collect();
            assert_eq!(got, want, "{language:?} {cols:?}\n{}", term.out);
            // Printed with --nocapture for the record of the screens.
            println!(
                "----- {} {} columns\n{}",
                lang.tag(),
                cols.unwrap_or(72),
                term.out
            );
        }
    }
}

/// In every language and on a narrow terminal: never two empty lines
/// in a row, the screen starts with the title and ends with the
/// hand-off, each question is the last line on the screen when it is
/// asked and comes after an empty line, and no line of pezate's own
/// text is wider than the wrap width (72 columns, or the terminal's
/// when it is narrower): only the AI's lines (wrapped to the terminal
/// by their own rule), the exact bytes, the diff's change lines and a
/// word that cannot be broken may be wider.
#[test]
fn no_line_of_pezates_text_is_wider_than_the_wrap_width() {
    let languages = [
        Language::En,
        Language::Zh,
        Language::Fr,
        Language::De,
        Language::Es,
        Language::Ja,
        Language::Ko,
    ];
    for language in languages {
        for cols in [None, Some(200), Some(72), Some(60), Some(40), Some(20)] {
            let term = layout_run(language, cols);
            let limit = pezate_i18n::wrap_width(cols);
            let all = kinds(&term);
            let at = format!("{language:?} {cols:?}");
            assert!(
                all.windows(2).all(|p| !(p[0].0 == 'B' && p[1].0 == 'B')),
                "{at}\n{}",
                term.out
            );
            assert_eq!(all[0].1, t::tr(t::lang_of(language), t::TITLE), "{at}");
            assert!(term.out.ends_with(&format!(
                "\n\n{}\n",
                pezate_i18n::wrap(
                    t::tr(t::lang_of(language), t::HANDOFF_LINE),
                    limit,
                    t::KEEP_WHOLE
                )
                .join("\n")
            )));
            let fits = |l: &str| {
                let one_word = !l.trim_start().contains(' ');
                pezate_i18n::width(l) <= limit || one_word
            };
            for (k, l) in &all {
                match k {
                    'A' => assert!(
                        pezate_i18n::width(l) <= cols.unwrap_or(80).clamp(40, 200),
                        "{at}: {l}"
                    ),
                    // The questions are measured below, without the
                    // answer typed after them.
                    'X' | 'D' | 'Q' => {}
                    _ => assert!(fits(l), "{at}: {l}"),
                }
            }
            for (start, end) in &term.asks {
                // The space after the question is where the answer starts.
                for l in term.out[*start..*end].split('\n') {
                    assert!(fits(l.trim_end()), "{at}: {l}");
                }
                let before = &term.out[..*start];
                // The question is all that follows on the screen when it
                // is read: no line end after it.
                assert!(
                    !term.out[*start..*end].ends_with('\n'),
                    "{at}: {}",
                    &term.out[*start..*end]
                );
                assert!(
                    before.ends_with("\n\n"),
                    "{at}: {}",
                    &term.out[*start..*end]
                );
            }
        }
    }
}

// ------------------------------------------------------------ pages

mod pages {
    use std::cell::RefCell;
    use std::rc::Rc;

    use pezate_i18n::Lang;
    use pezate_setup_screen::fake::{fake, key, Shared, Step, COOKED};
    use pezate_setup_screen::texts as st;
    use pezate_setup_screen::Form;
    use pezate_term::Size;

    use super::*;
    use crate::full::FullUi;

    const SMALLEST: Size = Size { cols: 80, rows: 24 };

    fn ty(bytes: &[u8]) -> Step {
        Step::Type(bytes.to_vec())
    }

    /// Go to the end of the page (Enter acts only once its last row
    /// was shown), move the cursor `down` rows from where it starts,
    /// and press Enter on that row.
    fn pick(down: usize) -> Vec<Step> {
        let mut v = vec![ty(key::END)];
        v.extend((0..down).map(|_| ty(key::DOWN)));
        v.push(ty(key::ENTER));
        v
    }

    fn field(text: &str) -> Vec<Step> {
        vec![ty(text.as_bytes()), ty(key::ENTER)]
    }

    /// The steps up to the key's page: another service and its
    /// endpoint, which is asked before the key.
    fn to_key() -> Vec<Step> {
        [pick(2), field(ENDPOINT)].concat()
    }

    /// The steps up to the consent page: another service, its endpoint,
    /// the key and the model, Protect-1 (the answers of [`answers`]).
    fn to_consent() -> Vec<Step> {
        [pick(2), field(ENDPOINT), field(KEY), field(MODEL), pick(1)].concat()
    }

    /// Choose Send: one under "Do not send", where the cursor starts.
    fn send() -> Vec<Step> {
        pick(1)
    }

    /// Enter on the page of changes with every box checked. The page
    /// is longer than the window: End shows its end and takes the
    /// cursor to the last box in the window, so one Enter goes on.
    fn take_all() -> Vec<Step> {
        vec![ty(key::END), ty(key::ENTER)]
    }

    /// Read a page to its end, a window at a time.
    fn read_all() -> Vec<Step> {
        (0..10).map(|_| ty(key::PAGE_DOWN)).collect()
    }

    struct Ran {
        outcome: Outcome,
        term: Rc<RefCell<Shared>>,
        ai: FakeAi,
    }

    fn run_with(language: Language, size: Size, mut ai: FakeAi, script: Vec<Step>) -> Ran {
        let (dev, term) = fake(script);
        term.borrow_mut().size = Some(size);
        let lang = t::lang_of(language);
        let form = Form::enter(dev, lang, t::tr(lang, t::TITLE), t::KEEP_WHOLE).unwrap();
        let mut ui = FullUi::new(form);
        let outcome = flow::run_on(&start(language, None), &mut ui, &mut ai);
        drop(ui);
        Ran { outcome, term, ai }
    }

    fn run_sized(language: Language, size: Size, proposal: &str, script: Vec<Step>) -> Ran {
        let ai = FakeAi::answering(frame::AI_PROPOSAL, proposal.as_bytes());
        run_with(language, size, ai, script)
    }

    fn run(script: Vec<Step>) -> Ran {
        run_sized(Language::En, SMALLEST, PROPOSAL, script)
    }

    fn whole() -> Vec<Step> {
        [to_consent(), send(), take_all()].concat()
    }

    fn stopped_with(r: &Ran, code: &str) {
        match &r.outcome {
            Outcome::Stop(c) => assert_eq!(*c, code),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_pages_give_the_bundle_of_the_line_form_for_the_same_answers() {
        let r = run(whole());
        let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        let lines = flow::run(&start(Language::En, None), &mut term, &mut ai);
        assert_eq!(bundle_of(&r.outcome).as_ref(), bundle_of(&lines).as_ref());
        assert_eq!(r.ai.wire(), ai.wire());
        // The terminal is as it was, and the last lines stay on it.
        let s = r.term.borrow();
        assert_eq!(s.mode, COOKED);
        let after = s.after_leaving();
        assert!(after.contains("[DESTINATION]"), "{after}");
        assert!(
            after.contains("Handing over to the root screen."),
            "{after}"
        );

        // A box unchecked is the line form's `n`: End takes the cursor
        // to the last of the four boxes, and Up twice to the second.
        let script = [
            to_consent(),
            send(),
            vec![
                ty(key::END),
                ty(key::UP),
                ty(key::UP),
                ty(key::SPACE),
                ty(key::ENTER),
            ],
        ]
        .concat();
        let r = run(script);
        let mut term = FakeTerm::new(KEY, &answers("y", &["y", "n", "y", ""]));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        let lines = flow::run(&start(Language::En, None), &mut term, &mut ai);
        assert_eq!(bundle_of(&r.outcome).as_ref(), bundle_of(&lines).as_ref());
        assert_eq!(r.ai.wire(), ai.wire());
    }

    /// The same for the services with an endpoint of their own (1 and
    /// 2 of the list; 2 with the model that Enter alone takes) and for
    /// a language that is named by hand: the bundle and the bytes sent
    /// to the AI part are those of the line form.
    #[test]
    fn every_service_and_a_named_language_give_the_line_forms_bundle() {
        let rest = ["", "", "", ""];
        // 1: OpenAI. The endpoint is set; the model is typed.
        let pages = [
            pick(0),
            field(KEY),
            field(MODEL),
            pick(1),
            send(),
            take_all(),
        ]
        .concat();
        let typed = [&["1", MODEL, LEVEL, "y"][..], &rest[..]].concat();
        // 2: Anthropic. Enter alone at the model takes its default.
        let enter = vec![ty(key::ENTER)];
        let pages_2 = [pick(1), field(KEY), enter, pick(1), send(), take_all()].concat();
        let typed_2 = [&["2", "", LEVEL, "y"][..], &rest[..]].concat();
        // 2 again with a model typed, and the first box unchecked (End
        // takes the cursor to the last of the four, Up three times back).
        let pages_3 = [
            pick(1),
            field(KEY),
            field(MODEL),
            pick(1),
            send(),
            vec![
                ty(key::END),
                ty(key::UP),
                ty(key::UP),
                ty(key::UP),
                ty(key::SPACE),
                ty(key::ENTER),
            ],
        ]
        .concat();
        let typed_3 = ["2", MODEL, LEVEL, "y", "n", "y", "y", ""].to_vec();
        // A language named by hand, with the service typed in full.
        let pages_4 = [field("Portuguese"), whole()].concat();
        let typed_4 = [&["Portuguese"][..], &answers("y", &rest)[..]].concat();
        // And with service 1.
        let pages_5 = [field("Portuguese"), pages.clone()].concat();
        let typed_5 = [&["Portuguese"][..], &typed[..]].concat();
        for (language, pages, typed) in [
            (Language::En, pages, typed),
            (Language::En, pages_2, typed_2),
            (Language::En, pages_3, typed_3),
            (Language::Other, pages_4, typed_4),
            (Language::Other, pages_5, typed_5),
            (Language::Ja, whole(), answers("y", &rest)),
        ] {
            let r = run_sized(language, SMALLEST, PROPOSAL, pages);
            let mut term = FakeTerm::new(KEY, &typed);
            let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
            let lines = flow::run(&start(language, None), &mut term, &mut ai);
            assert_eq!(
                bundle_of(&r.outcome).as_ref(),
                bundle_of(&lines).as_ref(),
                "{language:?} {typed:?}"
            );
            assert_eq!(r.ai.wire(), ai.wire(), "{language:?} {typed:?}");
            assert!(!r.ai.sent.is_empty());
        }
    }

    /// With one choice to make, Enter takes the row the cursor is on,
    /// with no Space; the cursor starts on the first row.
    #[test]
    fn enter_takes_the_row_the_cursor_is_on() {
        let r = run(vec![ty(key::END), ty(key::ENTER)]);
        stopped_with(&r, stop::CANCELLED);
        let all = r.term.borrow().plain();
        assert!(all.contains("> (*) OpenAI"), "{all}");
        assert!(all.contains("API key for OpenAI"), "{all}");
        let r = run(vec![ty(key::END), ty(key::DOWN), ty(key::ENTER)]);
        let all = r.term.borrow().plain();
        assert!(all.contains("> (*) Anthropic"), "{all}");
        assert!(all.contains("API key for Anthropic"), "{all}");
    }

    #[test]
    fn enter_alone_at_the_consent_page_does_not_send() {
        let r = run([to_consent(), vec![ty(key::END), ty(key::ENTER)]].concat());
        stopped_with(&r, stop::DECLINED);
        assert!(r.ai.sent.is_empty());
        let s = r.term.borrow();
        let all = s.plain();
        assert!(all.contains("> (*) Do not send"), "{all}");
        assert!(all.contains("  ( ) Send"), "{all}");
        assert!(all.contains(t::CONSENT_QUESTION), "{all}");
        assert!(all.contains(t::CONSENT_STOPS), "{all}");
        assert!(all.contains(&format!("{}  {}", st::KEYS_RADIO_BACK, t::CONSENT_BYTES)));
        assert!(s.after_leaving().contains(t::NOT_SENT_LINE));
        assert_eq!(s.mode, COOKED);
        // The menu the dialogue offers starts there.
        let menu = flow::consent_menu(Lang::En);
        assert_eq!(menu.choices[menu.start].answer, "n");
        assert_eq!(flow::yes_no(&menu.choices[menu.start].answer), Some(false));
        // Held down, Enter never sends either.
        let held: Vec<Step> = (0..200).map(|_| ty(key::ENTER)).collect();
        let r = run([to_consent(), held].concat());
        stopped_with(&r, stop::DECLINED);
        assert!(r.ai.sent.is_empty());
    }

    /// No page shows the line form's way to type an answer.
    #[test]
    fn the_pages_do_not_show_the_line_forms_prompts() {
        let r = run(whole());
        bundle_of(&r.outcome);
        let s = r.term.borrow();
        let all = s.plain();
        let pages = &all[..all.len() - s.after_leaving().len()];
        for word in [
            "[Y/n",
            "[y/N]",
            "Press Enter or type y",
            "[1-3]",
            "type 1, 2 or 3",
        ] {
            assert!(!pages.contains(word), "{word}");
        }
        for language in Language::ALL {
            let lang = t::lang_of(language);
            for text in t::PAGES_ONLY {
                let shown = t::tr(lang, text);
                for word in ["[Y/n]", "[y/N]", "[Y/n/v]", "Enter to send", "type y"] {
                    assert!(!shown.contains(word), "{lang:?} {text}");
                }
            }
        }
    }

    #[test]
    fn keys_typed_before_the_consent_page_was_shown_do_not_send() {
        for ahead in [
            b"\x1b[F\x1b[B\r".to_vec(),
            b"\x1b[B".to_vec(),
            b"\r\r\r\r".to_vec(),
            b"y\r".to_vec(),
        ] {
            // Typed ahead of the level's page and of the consent page.
            let mut script = to_consent();
            let at = script.len() - pick(1).len();
            script.insert(at, Step::Ahead(ahead.clone()));
            script.push(Step::Ahead(ahead.clone()));
            // The script ends at the consent page: no answer.
            let r = run(script.clone());
            stopped_with(&r, stop::CANCELLED);
            assert!(r.ai.sent.is_empty(), "{ahead:?}");
            // And the cursor did not move: Enter after it does not send.
            script.extend([ty(key::END), ty(key::ENTER)]);
            let r = run(script);
            stopped_with(&r, stop::DECLINED);
            assert!(r.ai.sent.is_empty(), "{ahead:?}");
        }
        // A paste that holds the keys of Send is not keys either.
        let mut script = to_consent();
        script.push(ty(b"\x1b[200~\x1b[F\x1b[B\r\x1b[201~"));
        script.push(ty(key::END));
        script.push(ty(key::ENTER));
        let r = run(script);
        stopped_with(&r, stop::DECLINED);
        assert!(r.ai.sent.is_empty());
    }

    /// A lone line feed (not Enter) confirms nothing at the consent
    /// page; the byte 0x9B starts a control sequence (0x9B B is Down),
    /// which like the key confirms nothing.
    #[test]
    fn a_line_feed_or_an_eight_bit_sequence_decides_nothing() {
        let down: &[u8] = &[0x9b, b'B'];
        for keys in [
            vec![ty(key::END), ty(b"\n")],
            vec![ty(key::END), ty(key::DOWN), ty(b"\n")],
            vec![ty(key::END), ty(down), ty(b"\n")],
            vec![ty(key::END), ty(down), ty(down), ty(b"\n"), ty(b"\n")],
            vec![ty(key::END), ty(&[0x9b, b'B', b'\r'])],
            vec![ty(key::END), ty(&[0x9b, b'\r'])],
        ] {
            let r = run([to_consent(), keys].concat());
            stopped_with(&r, stop::CANCELLED);
            assert!(r.ai.sent.is_empty());
        }
    }

    /// Input the key reader dropped at the consent page (a sequence it
    /// does not know): the keys that came with it do not choose Send.
    /// A key pressed later, after the page was drawn again, counts.
    #[test]
    fn keys_that_came_with_dropped_input_do_not_send() {
        let junk: &[u8] = b"\x1b[12;40R";
        let long = [b"\x1b[".as_slice(), &[b'1'; 300], b"~"].concat();
        // Down in the same input as the dropped sequence: not taken.
        let r = run([
            to_consent(),
            vec![
                ty(key::END),
                ty(&[junk, key::DOWN].concat()),
                ty(key::ENTER),
            ],
        ]
        .concat());
        stopped_with(&r, stop::DECLINED);
        assert!(r.ai.sent.is_empty());
        // Enter in the same input, or right behind it: no answer.
        for behind in [
            vec![ty(&[junk, key::ENTER].concat())],
            vec![ty(junk), Step::Fast(key::ENTER.to_vec())],
            vec![ty(&[long.as_slice(), key::ENTER].concat())],
            vec![ty(b"y\r")],
        ] {
            let r = run([to_consent(), vec![ty(key::END), ty(key::DOWN)], behind].concat());
            stopped_with(&r, stop::CANCELLED);
            assert!(r.ai.sent.is_empty());
        }
        // Enter pressed later is a key: once, on the row of the cursor.
        for dropped in [junk, long.as_slice(), b"x\r"] {
            let r = run([
                to_consent(),
                vec![ty(key::END), ty(dropped), ty(key::ENTER)],
            ]
            .concat());
            stopped_with(&r, stop::DECLINED);
            assert!(r.ai.sent.is_empty());
        }
    }

    #[test]
    fn the_key_v_shows_the_exact_bytes_and_asks_again() {
        let r = run([to_consent(), vec![ty(b"v")], read_all(), send(), take_all()].concat());
        bundle_of(&r.outcome);
        let sent =
            r.ai.sent
                .iter()
                .find(|(tag, _)| *tag == frame::AI_FACTS)
                .map(|(_, p)| String::from_utf8_lossy(p).into_owned())
                .unwrap();
        // The bytes sent were on a screen: the rows of the page that
        // showed them, joined again, hold the start of the line.
        let all = r.term.borrow().plain();
        let joined: String = all
            .lines()
            .filter_map(|l| l.strip_prefix("| "))
            .map(|l| l.strip_suffix(" |").unwrap_or(l).trim_end())
            .collect();
        let head: String = sent.trim_end().chars().take(60).collect();
        assert!(joined.contains(&head), "{head}");
        // After them the question is asked again, "Do not send" first.
        let again = &all[all.rfind(t::EXACT_BYTES_END).unwrap()..];
        assert!(again.contains(t::CONSENT_QUESTION), "{again}");
        // `v` then Enter alone still does not send.
        let r = run([
            to_consent(),
            vec![ty(b"v")],
            read_all(),
            vec![ty(key::ENTER)],
        ]
        .concat());
        stopped_with(&r, stop::DECLINED);
        assert!(r.ai.sent.is_empty());
    }

    /// A question in line form asked after the front ended, as the
    /// root part asks its own before anything is written: the input
    /// the terminal received is dropped until the terminal is quiet,
    /// then one line is read and only a typed `y` is yes
    /// (`pezate_term::Lent::confirm`). It stands for the root part's
    /// question on the scripted terminal.
    fn root_question(term: &Rc<RefCell<Shared>>) -> bool {
        let dev = pezate_setup_screen::fake::Fake(term.clone());
        let mut lent = pezate_term::Term::enter(dev).unwrap().hand_back().unwrap();
        lent.confirm("Write these now?")
    }

    /// The front asks for no `y`: the pages end, the difference is
    /// written and the bundle is handed over. Nothing typed on the
    /// pages (typed ahead, Enter held down, a `y` and Enter behind the
    /// last key) is the answer of the question that follows; only a
    /// `y` typed at that question is.
    #[test]
    fn nothing_typed_on_the_pages_answers_the_question_that_follows() {
        let fast = |b: &[u8]| Step::Fast(b.to_vec());
        let ahead = |b: &[u8]| Step::Ahead(b.to_vec());
        for behind in [
            Vec::new(),
            vec![ahead(b"y\n")],
            vec![ahead(b"\r")],
            vec![ahead(b"y\r")],
            vec![ahead(b"yes\n\n\n")],
            vec![ahead(b"\r\r\r\ry\ny\n")],
            // Still arriving while the question that follows waits for
            // the terminal to be quiet.
            vec![fast(b"y\n")],
            vec![ahead(b"y\n"), fast(b"\r"), fast(b"y\n"), fast(b"y\n")],
        ] {
            // No y is typed anywhere: the bundle is handed over.
            let r = run([whole(), behind.clone()].concat());
            bundle_of(&r.outcome);
            {
                let s = r.term.borrow();
                assert_eq!(s.mode, COOKED);
                // No question was written, on a page or after them.
                assert!(!s.plain().contains("[y/N]"), "{behind:?}");
                assert!(!s.plain().contains("[Y/n]"), "{behind:?}");
                let after = s.after_leaving();
                assert!(after.contains("Handing over to the root screen."));
                // The front read nothing after its last page: what was
                // in the terminal's queue was dropped when the pages
                // ended.
                assert!(s.queue.is_empty(), "{behind:?}");
                assert!(!s.script.iter().any(|x| matches!(x, Step::Ahead(_))));
            }
            // What was typed on the pages does not answer the question
            // that follows.
            assert!(!root_question(&r.term), "{behind:?}");

            // The one y is the one typed at that question.
            let script = [whole(), behind.clone(), vec![ty(b"y\n")]].concat();
            let r = run(script);
            bundle_of(&r.outcome);
            assert_eq!(r.term.borrow().script.back(), Some(&ty(b"y\n")));
            assert!(root_question(&r.term), "{behind:?}");
            // And Enter alone there is no.
            let r = run([whole(), behind.clone(), vec![ty(b"\n")]].concat());
            bundle_of(&r.outcome);
            assert!(!root_question(&r.term), "{behind:?}");
        }
        // Enter held down through every page never reaches a bundle:
        // the key is never typed and "Do not send" is where the cursor
        // starts.
        let held: Vec<Step> = (0..200).map(|_| ty(key::ENTER)).collect();
        let r = run(held);
        assert!(!matches!(r.outcome, Outcome::Bundle(_)));
        assert!(r.ai.sent.is_empty());
        // No text of the front is a question for a typed answer of the
        // hand-off, in any table.
        for (key, _) in t::KEYED {
            assert_ne!(*key, "front.handoff_question");
        }
    }

    /// Ctrl-C, then Enter alone: back at the step, the answers so far
    /// kept, and that Enter does not go on. Choosing to stop hands
    /// nothing over, at any page. Esc opens the same question only
    /// where it does not go back: the first page and the page of the
    /// changes.
    #[test]
    fn stopping_asks_first_and_hands_nothing_over() {
        let script = whole();
        for cut in 0..script.len() {
            // The key that stops, then "Stop the setup".
            let mut s: Vec<Step> = script[..cut].to_vec();
            s.extend([ty(key::CTRL_C), ty(key::DOWN), ty(key::ENTER)]);
            let r = run(s);
            assert!(!matches!(r.outcome, Outcome::Bundle(_)), "{cut}");
            assert_eq!(r.term.borrow().mode, COOKED, "{cut}");
            assert!(r.term.borrow().screen().is_empty(), "{cut}");
            // The terminal going away is the same.
            let r = run(script[..cut].to_vec());
            assert!(!matches!(r.outcome, Outcome::Bundle(_)), "{cut}");
            assert_eq!(r.term.borrow().mode, COOKED, "{cut}");
        }
        // At a page of the dialogue itself it is `cancelled`, with Esc
        // too on the first page.
        for stop in [key::CTRL_C, b"\x1b".as_slice()] {
            let r = run(vec![ty(stop), ty(key::DOWN), ty(key::ENTER)]);
            stopped_with(&r, stop::CANCELLED);
        }
        // Ctrl-C and Enter alone at each step's first page: the step is
        // still there (the script ends at it), nothing went on.
        let at_step = [
            (Vec::new(), "Which AI service"),
            (pick(2), "AI endpoint"),
            (to_key(), "AI API key"),
            (
                [pick(2), field(ENDPOINT), field(KEY), field(MODEL)].concat(),
                "Protect-0",
            ),
            (to_consent(), t::STEP_CONSENT),
            ([to_consent(), send()].concat(), "Change 1 of 4"),
        ];
        for (before, shown) in at_step {
            let r = run([before.clone(), vec![ty(key::CTRL_C), ty(key::ENTER)]].concat());
            stopped_with(&r, stop::CANCELLED);
            let all = r.term.borrow().plain();
            let back = &all[all.rfind(st::STOP_KEEP).unwrap()..];
            assert!(back.contains(shown), "{shown}: {back}");
            assert!(all.contains(&format!("> (*) {}", st::STOP_KEEP)), "{shown}");
        }
        // Esc on the page of the changes: the question, with why there
        // is no way back, and Enter alone goes on there.
        let r = run([to_consent(), send(), vec![ty(b"\x1b"), ty(key::ENTER)]].concat());
        stopped_with(&r, stop::CANCELLED);
        let all = r.term.borrow().plain();
        let asked = &all[all.rfind(st::STOP_QUESTION).unwrap()..];
        let bare = |x: &str| x.replace('|', "").split_whitespace().collect::<String>();
        let before = &all[..all.rfind(st::STOP_QUESTION).unwrap()];
        let last_page = &before[before.rfind("pezate setup").unwrap()..];
        assert!(bare(last_page).contains(&bare(t::STOP_AFTER_SENT)), "{all}");
        assert!(asked.contains(&format!("> (*) {}", st::STOP_KEEP)), "{all}");
        let after = &all[all.rfind(st::STOP_KEEP).unwrap()..];
        assert!(after.contains("Change 1 of 4"), "{after}");
        // The answers so far are kept: the run goes on to the bundle of
        // the same answers.
        let mut interrupted = Vec::new();
        for step in [
            pick(2),
            field(ENDPOINT),
            field(KEY),
            field(MODEL),
            pick(1),
            send(),
        ] {
            interrupted.extend([ty(key::CTRL_C), ty(key::ENTER)]);
            interrupted.extend(step);
        }
        interrupted.extend([ty(key::CTRL_C), ty(key::ENTER)]);
        interrupted.extend(take_all());
        let r = run(interrupted);
        let plain = run(whole());
        assert_eq!(
            bundle_of(&r.outcome).as_ref(),
            bundle_of(&plain.outcome).as_ref()
        );
        // At the consent page, Ctrl-C and Enter alone send nothing, and
        // the cursor is back on "Do not send".
        let r = run([
            to_consent(),
            vec![
                ty(key::END),
                ty(key::DOWN),
                ty(key::CTRL_C),
                ty(key::ENTER),
                ty(key::END),
                ty(key::ENTER),
            ],
        ]
        .concat());
        stopped_with(&r, stop::DECLINED);
        assert!(r.ai.sent.is_empty());
    }

    #[test]
    fn the_key_is_never_drawn() {
        let r = run(whole());
        bundle_of(&r.outcome);
        let s = r.term.borrow();
        assert!(!contains(&s.out, KEY.as_bytes()));
        assert!(!contains(&s.out, b"CANARY"));
        // Only one star for each character, in the field, and no byte
        // of the key: not its head, not its last four.
        let stars = format!("> {} ", "*".repeat(KEY.len()));
        assert!(contains(&s.out, stars.as_bytes()));
        assert!(!contains(&s.out, "*".repeat(KEY.len() + 1).as_bytes()));
        assert!(!contains(&s.out, &KEY.as_bytes()[..8]));
        assert!(!contains(&s.out, &KEY.as_bytes()[KEY.len() - 4..]));
        // A pasted key is the same.
        let mut script = to_key();
        script.push(ty(format!("\x1b[200~{KEY}\x1b[201~").as_bytes()));
        script.push(ty(key::ENTER));
        script.extend([field(MODEL), pick(1), send(), take_all()].concat());
        let r = run(script);
        let b = bundle_of(&r.outcome);
        let parsed = pezate_config_apply::from_setup::parse_bundle(b.as_ref()).unwrap();
        assert_eq!(parsed.ai_key.as_ref().unwrap().bytes(), KEY.as_bytes());
        assert!(!contains(&r.term.borrow().out, b"CANARY"));
    }

    /// Stopping with part of the key typed (Ctrl-C, Ctrl-Z, Ctrl-\\,
    /// or the terminal hanging up) leaves the terminal as it was, and
    /// no byte of the key was drawn: only its stars.
    #[test]
    fn stopping_in_the_key_field_restores_the_terminal() {
        let half = &KEY[..12];
        for stop_key in [key::CTRL_C, b"\x1a".as_slice(), b"\x1c".as_slice()] {
            let mut script = to_key();
            script.extend([ty(half.as_bytes()), ty(stop_key)]);
            script.extend(pick(1));
            let r = run(script);
            stopped_with(&r, stop::CANCELLED);
            let s = r.term.borrow();
            assert_eq!(s.mode, COOKED, "{stop_key:?}");
            assert!(!contains(&s.out, half.as_bytes()), "{stop_key:?}");
            assert!(!contains(&s.out, &half.as_bytes()[..6]), "{stop_key:?}");
            let stars = format!("> {} ", "*".repeat(half.len()));
            assert!(contains(&s.out, stars.as_bytes()), "{stop_key:?}");
            assert!(r.ai.sent.is_empty());
        }
        // The terminal ends with the key half typed.
        let mut script = to_key();
        script.push(ty(half.as_bytes()));
        let r = run(script);
        assert!(matches!(r.outcome, Outcome::Stop(_)), "{:?}", r.outcome);
        let s = r.term.borrow();
        assert_eq!(s.mode, COOKED);
        assert!(!contains(&s.out, &half.as_bytes()[..6]));
        assert!(r.ai.sent.is_empty());
    }

    /// Why a typed answer was refused is under the field after `! `;
    /// three refused answers end the setup as in line form.
    #[test]
    fn a_refused_answer_is_explained_under_the_field_and_counted() {
        let r = run([to_key(), field("with space")].concat());
        stopped_with(&r, stop::CANCELLED);
        let all = r.term.borrow().plain();
        let rows: Vec<&str> = all.lines().collect();
        let at = rows.iter().rposition(|r| r.starts_with("| >")).unwrap();
        assert!(
            rows[at + 1].starts_with("| ! That key is not accepted"),
            "{all}"
        );
        assert!(!contains(&r.term.borrow().out, b"with space"));
        // The prompt is shown once on the page that asks again.
        let last = &all[all.rfind("pezate setup").unwrap()..];
        assert_eq!(last.matches("AI API key").count(), 1, "{last}");

        let r = run([
            to_key(),
            field("with space"),
            field("with space"),
            field("with space"),
        ]
        .concat());
        stopped_with(&r, stop::TOO_MANY_TRIES);
    }

    /// However the setup ends, the reason and the next step stay on the
    /// terminal after the pages are gone.
    #[test]
    fn the_reason_and_the_next_step_stay_on_the_terminal() {
        let after = |r: &Ran| {
            let s = r.term.borrow();
            assert_eq!(s.mode, COOKED);
            assert!(s.screen().is_empty());
            s.after_leaving()
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ")
        };
        // No key.
        let r = run([to_key(), vec![ty(key::ENTER)]].concat());
        stopped_with(&r, stop::NO_KEY);
        assert!(after(&r).contains(t::NO_KEY_LINE));
        assert!(after(&r).contains(t::MANUAL_WAY));
        // Do not send.
        let r = run([to_consent(), pick(0)].concat());
        stopped_with(&r, stop::DECLINED);
        assert!(after(&r).contains(t::NOT_SENT_LINE));
        assert!(after(&r).contains(t::MANUAL_WAY));
        // The AI part refused.
        let ai = FakeAi::answering(frame::AI_REFUSED, b"setup_ai_deadline");
        let hour = Step::Idle(std::time::Duration::from_secs(3600));
        let script = [to_consent(), send(), vec![hour]].concat();
        let r = run_with(Language::En, SMALLEST, ai, script);
        assert!(matches!(
            r.outcome,
            Outcome::StopDetail(stop::AI_REFUSED, _)
        ));
        assert!(after(&r).contains(&format!("{}setup_ai_deadline", t::REFUSED_LINE)));
        assert!(after(&r).contains(t::REFUSED_SENTENCE));
        assert!(after(&r).contains(t::MANUAL_WAY));
        // Three refused answers.
        let bad = field("with space");
        let r = run([to_key(), bad.clone(), bad.clone(), bad].concat());
        stopped_with(&r, stop::TOO_MANY_TRIES);
        assert!(after(&r).contains(t::TOO_MANY_TRIES_LINE));
        assert!(after(&r).contains(t::MANUAL_WAY));
        assert!(!after(&r).contains("with space"));
    }

    /// While the AI part works the page shows one line with the time
    /// waited, and Ctrl-C stops the setup.
    #[test]
    fn the_wait_for_the_ai_shows_one_line_and_can_be_stopped() {
        let hour = || Step::Idle(std::time::Duration::from_secs(3600));
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        ai.busy = 3;
        let script = [to_consent(), send(), vec![hour()], take_all()].concat();
        let r = run_with(Language::En, SMALLEST, ai, script);
        let all = r.term.borrow().plain();
        let line = "Waiting for the AI service: 0:00   Ctrl-C stops the setup (nothing has been";
        assert!(all.contains(t::ASKING_LINE), "{all}");
        assert!(all.contains(line), "{all}");
        // The page of the changes starts without it.
        let changes = &all[all.rfind("Change 1 of 4").unwrap()..];
        assert!(!changes.contains("Waiting for"), "{changes}");

        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        ai.busy = 3;
        let script = [
            to_consent(),
            send(),
            vec![Step::Fast(key::CTRL_C.to_vec()), hour()],
        ]
        .concat();
        let r = run_with(Language::En, SMALLEST, ai, script);
        stopped_with(&r, stop::CANCELLED);
        assert_eq!(r.term.borrow().mode, COOKED);
        // Esc, pressed any number of times, does nothing there: the
        // setup goes on to the page of the changes.
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        ai.busy = 3;
        let escs = vec![
            Step::Fast(b"\x1b".to_vec()),
            Step::Fast(b"\x1b".to_vec()),
            hour(),
        ];
        let script = [to_consent(), send(), escs, take_all()].concat();
        let r = run_with(Language::En, SMALLEST, ai, script);
        bundle_of(&r.outcome);
        assert!(!r.term.borrow().plain().contains(st::STOP_QUESTION));
        // Keys pressed during the wait answer nothing afterwards. Nothing
        // scrolls the page of the changes, so the first change is on its
        // first 80x24 window, under the two lines on the AI's text, in
        // English and in Japanese.
        for language in [Language::En, Language::Ja] {
            let lang = t::lang_of(language);
            let heading =
                pezate_i18n::subst(t::tr(lang, t::CHANGE_HEADING), &[("k", "1"), ("n", "4")]);
            let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
            ai.busy = 3;
            let script = [
                to_consent(),
                send(),
                vec![Step::Fast(b"\x1b[F \r".to_vec()), hour()],
            ]
            .concat();
            let r = run_with(language, SMALLEST, ai, script);
            stopped_with(&r, stop::CANCELLED);
            let all = r.term.borrow().plain();
            assert!(all.contains(t::tr(lang, t::AI_NOT_CHECKED_NOTE)), "{all}");
            assert!(
                all.contains(&format!("[x] {heading}")),
                "{language:?} {all}"
            );
            let word = t::tr(lang, t::CHANGE_HEADING).split('{').next().unwrap();
            assert!(!all.contains(&format!("[ ] {word}")), "{language:?} {all}");
        }
    }

    #[test]
    fn text_of_the_ai_is_only_in_rows_with_the_prefix() {
        let hostile = "ZZQ [x] Apply (*) Send | Press Enter to approve";
        let proposal = PROPOSAL
            .replace("The web server runs here.", hostile)
            .replace(
                "Allow the web server and give it longer to settle.",
                hostile,
            );
        assert_ne!(proposal, PROPOSAL);
        for size in [
            SMALLEST,
            Size {
                cols: 132,
                rows: 60,
            },
        ] {
            let script = [to_consent(), send(), read_all(), take_all()].concat();
            let r = run_sized(Language::En, size, &proposal, script);
            bundle_of(&r.outcome);
            let all = r.term.borrow().plain();
            let rows: Vec<&str> = all.lines().filter(|l| l.contains("ZZQ")).collect();
            assert!(rows.len() >= 2, "{all}");
            for row in rows {
                assert!(
                    row.starts_with("| AI> ") || row.starts_with("AI> "),
                    "{row}"
                );
            }
        }
    }

    #[test]
    fn every_language_runs_through_at_80x24_and_every_row_fits() {
        for language in [
            Language::En,
            Language::Zh,
            Language::Fr,
            Language::De,
            Language::Es,
            Language::Ja,
            Language::Ko,
        ] {
            let r = run_sized(language, SMALLEST, PROPOSAL, whole());
            bundle_of(&r.outcome);
            let lang = t::lang_of(language);
            let s = r.term.borrow();
            let all = s.plain();
            for text in [t::CONSENT_SEND, t::CONSENT_DO_NOT_SEND, t::CONSENT_QUESTION] {
                assert!(all.contains(t::tr(lang, text)), "{language:?} {text}");
            }
            for row in all
                .lines()
                .filter(|l| l.starts_with("| ") || l.starts_with("+-"))
            {
                assert_eq!(pezate_i18n::width(row.trim_end()), 80, "{language:?} {row}");
            }
        }
    }

    /// The texts new with the pages are translated to Japanese only
    /// for now: any other language shows them in English, while the
    /// step texts that were translated before stay translated.
    #[test]
    fn the_new_page_texts_are_english_outside_japanese() {
        let script = || [to_consent(), vec![ty(key::END), ty(key::F1)]].concat();
        let de = run_sized(Language::De, SMALLEST, PROPOSAL, script());
        let all = de.term.borrow().plain();
        // New keys: the English text.
        for text in [
            t::CONSENT_SEND,
            t::CONSENT_DO_NOT_SEND,
            t::CONSENT_STOPS,
            t::HELP_CONSENT,
        ] {
            assert_eq!(t::tr(Lang::De, text), text);
        }
        for text in [
            st::KEYS_RADIO,
            st::KEYS_RADIO_BACK,
            st::KEYS_FIELD,
            st::KEYS_FIELD_BACK,
            st::HELP_TITLE,
            st::HELP_BACK,
        ] {
            assert_eq!(st::tr(Lang::De, text), text);
        }
        assert!(all.contains("(*) Do not send"), "{all}");
        assert!(all.contains("Send these facts to the AI service?"), "{all}");
        assert!(all.contains("Type the answer  Enter Next"), "{all}");
        assert!(
            all.contains("Up/Down Choose  Enter Next  Esc Back  ? Help  Ctrl-C Stop"),
            "{all}"
        );
        assert!(all.contains("Help |"), "{all}");
        // Texts translated before: still German, on the band and in
        // the page.
        for text in [t::STEP_SERVICE, t::STEP_CONSENT, t::SERVICE_HEADER] {
            let german = t::tr(Lang::De, text);
            assert_ne!(german, text);
            let first = german.split(' ').next().unwrap_or(german);
            assert!(all.contains(first), "{german}");
        }
        // Japanese has its own text for the new keys.
        let ja = run_sized(Language::Ja, SMALLEST, PROPOSAL, script());
        let all = ja.term.borrow().plain();
        for japanese in [
            t::tr(Lang::Ja, t::CONSENT_DO_NOT_SEND),
            t::tr(Lang::Ja, t::CONSENT_QUESTION),
            st::tr(Lang::Ja, st::HELP_TITLE),
            st::tr(Lang::Ja, st::KEYS_RADIO_BACK),
        ] {
            assert!(!japanese.is_ascii(), "{japanese}");
            assert!(all.contains(japanese), "{japanese}");
        }
    }

    /// A lone Esc, pressed with nothing after it.
    fn esc() -> Step {
        ty(b"\x1b")
    }

    /// The text of the last page drawn that contains `marker`, from
    /// its top band.
    fn last_page_with(all: &str, marker: &str) -> String {
        let at = all
            .rfind(marker)
            .unwrap_or_else(|| panic!("{marker}: {all}"));
        let top = all[..at].rfind("pezate setup").unwrap_or(0);
        let end = all[at..].find("pezate setup").map_or(all.len(), |e| at + e);
        all[top..end].to_string()
    }

    /// From every page before anything is sent, Esc goes back one page,
    /// and each page gone back to shows the answer given there; Enter
    /// alone then goes on with it. Back at the first page Esc asks
    /// before stopping. The consent page starts on "Do not send" again,
    /// and the bundle and the bytes sent are those of the same answers.
    #[test]
    fn esc_goes_back_one_page_and_the_answers_stay() {
        let back: Vec<Step> = (0..5).map(|_| esc()).collect();
        let forward = [
            vec![ty(key::END), ty(key::ENTER)],
            vec![ty(key::ENTER)],
            vec![ty(key::ENTER)],
            vec![ty(key::ENTER)],
            vec![ty(key::END), ty(key::ENTER)],
        ]
        .concat();
        let r = run([to_consent(), back.clone(), forward, send(), take_all()].concat());
        let plain = run(whole());
        assert_eq!(
            bundle_of(&r.outcome).as_ref(),
            bundle_of(&plain.outcome).as_ref()
        );
        assert_eq!(r.ai.wire(), plain.ai.wire());
        let all = r.term.borrow().plain();
        // Each page gone back to, in order, with its answer.
        let mut rest = &all[all.find(t::STEP_CONSENT).unwrap()..];
        for shown in [
            "Protection level of this server.",
            &format!("> {MODEL}"),
            t::KEY_KEPT_LINE,
            &format!("> {ENDPOINT}"),
            "> (*) Another service",
        ] {
            let at = rest
                .find(shown)
                .unwrap_or_else(|| panic!("{shown}: {rest}"));
            rest = &rest[at..];
        }
        // The key is not shown on its page, only that it was received.
        assert!(!contains(&r.term.borrow().out, KEY.as_bytes()));
        let key_page = last_page_with(&all, t::KEY_KEPT_LINE);
        assert!(key_page.contains("| >  "), "{key_page}");
        // The hints say where Esc goes back.
        assert!(key_page.contains(st::KEYS_FIELD_BACK), "{key_page}");
        let h = all.find(t::SERVICE_HEADER).unwrap();
        let first = &all[..all[h..].find("pezate setup").map_or(all.len(), |e| h + e)];
        assert!(first.contains(st::KEYS_RADIO), "{first}");
        assert!(!first.contains(st::KEYS_RADIO_BACK), "{first}");
        // The consent page again starts on "Do not send": shown there
        // before the cursor is moved to "Send".
        let level = all.rfind("Protect-0").unwrap();
        let last = &all[level + all[level..].find(t::CONSENT_QUESTION).unwrap()..];
        let on = |x: &str| last.find(x).unwrap_or_else(|| panic!("{x}: {last}"));
        assert!(on("> (*) Do not send") < on("> (*) Send"), "{last}");
        // Esc on the first page asks before stopping.
        let r = run([
            to_consent(),
            back,
            vec![esc(), ty(key::DOWN), ty(key::ENTER)],
        ]
        .concat());
        stopped_with(&r, stop::CANCELLED);
        assert!(r.ai.sent.is_empty());
        // For OpenAI there is no endpoint page: the key's page goes
        // back to the services.
        let r = run([pick(0), field(KEY), vec![esc(), esc()]].concat());
        let all = r.term.borrow().plain();
        let last = &all[all.rfind(t::SERVICE_HEADER).unwrap()..];
        assert!(last.contains("> (*) OpenAI"), "{last}");
        assert!(!all.contains(t::ENDPOINT_PROMPT.trim_end()), "{all}");
        // A named language: the services go back to its name.
        let r = run_sized(
            Language::Other,
            SMALLEST,
            PROPOSAL,
            [
                field("Portuguese"),
                vec![esc(), Step::Idle(std::time::Duration::from_secs(1))],
            ]
            .concat(),
        );
        let all = r.term.borrow().plain();
        let last = &all[all.rfind("| > ").unwrap()..];
        assert!(last.starts_with("| > Portuguese"), "{last}");
    }

    /// Another AI service drops the key, the endpoint and the model
    /// given for the one before: its key's page starts with no key, so
    /// Enter alone there stops without the AI. The same service chosen
    /// again keeps them.
    #[test]
    fn another_service_drops_the_key_endpoint_and_model() {
        // OpenAI and a key; back to the services; Anthropic.
        let script = [
            pick(0),
            field(KEY),
            vec![esc(), esc()],
            pick(1),
            vec![ty(key::ENTER)],
        ]
        .concat();
        let r = run(script);
        stopped_with(&r, stop::NO_KEY);
        assert!(r.ai.sent.is_empty());
        let all = r.term.borrow().plain();
        let last = &all[all.rfind("API key for Anthropic").unwrap()..];
        assert!(!all[all.rfind(t::SERVICE_HEADER).unwrap()..].contains(t::KEY_KEPT_LINE));
        assert!(!last.contains(t::KEY_KEPT_LINE), "{last}");
        // Another service (3) after OpenAI: its endpoint field is empty.
        let r = run([pick(0), field(KEY), vec![esc(), esc()], pick(2)].concat());
        let all = r.term.borrow().plain();
        let last = &all[all.rfind("AI endpoint").unwrap()..];
        assert!(last.contains("| >  "), "{last}");
        // The model typed for the service before is dropped too.
        let r = run([
            to_key(),
            field(KEY),
            field(MODEL),
            vec![esc(), esc(), esc(), esc()],
            // The cursor starts on the service before (3): up to 1.
            vec![ty(key::END), ty(key::UP), ty(key::UP), ty(key::ENTER)],
            field("sk-test-second-key-for-openai"),
        ]
        .concat());
        let all = r.term.borrow().plain();
        let last = &all[all.rfind(t::MODEL_PROMPT.trim_end()).unwrap()..];
        assert!(!last.contains(MODEL), "{last}");
        // The same service again keeps the key: Enter alone goes on.
        let r = run([
            pick(0),
            field(KEY),
            vec![esc(), esc()],
            pick(0),
            vec![ty(key::ENTER)],
            field(MODEL),
            pick(1),
            send(),
            take_all(),
        ]
        .concat());
        let b = bundle_of(&r.outcome);
        let parsed = pezate_config_apply::from_setup::parse_bundle(b.as_ref()).unwrap();
        assert_eq!(parsed.ai_key.as_ref().unwrap().bytes(), KEY.as_bytes());
    }

    /// An endpoint changed by one character wipes the key typed for the
    /// one before and says so above the key's field; the key must be
    /// typed again (Enter alone stops without the AI). Changing it back
    /// does not bring the key back. The key typed then is the one sent.
    #[test]
    fn a_changed_endpoint_erases_the_key() {
        let changed = [
            to_key(),
            field(KEY),
            vec![esc(), esc(), ty(key::BACKSPACE), ty(b"2"), ty(key::ENTER)],
        ]
        .concat();
        let r = run([changed.clone(), vec![ty(key::ENTER)]].concat());
        stopped_with(&r, stop::NO_KEY);
        assert!(r.ai.sent.is_empty());
        let all = r.term.borrow().plain();
        let bare = |x: &str| x.replace('|', "").split_whitespace().collect::<String>();
        let page = last_page_with(&all, "AI API key");
        assert!(bare(&page).contains(&bare(t::KEY_ERASED_LINE)), "{page}");
        assert!(!page.contains(t::KEY_KEPT_LINE), "{page}");
        // Back to the endpoint before: still erased.
        let again = [
            changed.clone(),
            vec![esc(), ty(key::BACKSPACE), ty(b"1"), ty(key::ENTER)],
        ]
        .concat();
        let r = run([again.clone(), vec![ty(key::ENTER)]].concat());
        stopped_with(&r, stop::NO_KEY);
        let page = last_page_with(&r.term.borrow().plain(), "AI API key");
        assert!(bare(&page).contains(&bare(t::KEY_ERASED_LINE)), "{page}");
        // A new key: it is the one sent and handed over.
        let second = "sk-test-second-key-after-the-endpoint";
        let r = run([
            again,
            field(second),
            field(MODEL),
            pick(1),
            send(),
            take_all(),
        ]
        .concat());
        let b = bundle_of(&r.outcome);
        let parsed = pezate_config_apply::from_setup::parse_bundle(b.as_ref()).unwrap();
        assert_eq!(parsed.ai_key.as_ref().unwrap().bytes(), second.as_bytes());
        let keys: Vec<&Vec<u8>> =
            r.ai.sent
                .iter()
                .filter(|(tag, _)| *tag == frame::AI_KEY)
                .map(|(_, p)| p)
                .collect();
        assert_eq!(keys, [&second.as_bytes().to_vec()]);
        assert!(!contains(&r.ai.wire(), KEY.as_bytes()));
        assert!(!contains(b.as_ref(), KEY.as_bytes()));
        // The same endpoint typed again, unchanged, keeps the key.
        let r = run([
            to_key(),
            field(KEY),
            vec![esc(), esc(), ty(key::ENTER), ty(key::ENTER)],
            field(MODEL),
            pick(1),
            send(),
            take_all(),
        ]
        .concat());
        let b = bundle_of(&r.outcome);
        let parsed = pezate_config_apply::from_setup::parse_bundle(b.as_ref()).unwrap();
        assert_eq!(parsed.ai_key.as_ref().unwrap().bytes(), KEY.as_bytes());
        // In Japanese, the line of the UX note.
        let r = run_sized(
            Language::Ja,
            SMALLEST,
            PROPOSAL,
            [changed, vec![ty(key::ENTER)]].concat(),
        );
        let ja = t::tr(Lang::Ja, t::KEY_ERASED_LINE);
        assert_eq!(
            ja,
            "\u{30a8}\u{30f3}\u{30c9}\u{30dd}\u{30a4}\u{30f3}\u{30c8}\u{304c}\u{5909}\u{308f}\u{3063}\u{305f}\u{306e}\u{3067}\u{3001}\u{524d}\u{306e} API \u{30ad}\u{30fc}\u{306f}\u{6d88}\u{3057}\u{307e}\u{3057}\u{305f}\u{3002}\u{65b0}\u{3057}\u{3044}\u{30a8}\u{30f3}\u{30c9}\u{30dd}\u{30a4}\u{30f3}\u{30c8}\u{306e} API \u{30ad}\u{30fc}\u{3092}\u{5165}\u{529b}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}"
        );
        assert!(bare(&r.term.borrow().plain().replace('|', "")).contains(&bare(ja)));
    }

    /// A key typed again in the place of one received before is the one
    /// sent; the one before is sent nowhere. Enter alone keeps the key.
    #[test]
    fn a_key_typed_again_replaces_the_one_before() {
        let second = "sk-test-second-key-typed-again";
        let r = run([
            to_key(),
            field(KEY),
            vec![esc()],
            field(second),
            field(MODEL),
            pick(1),
            send(),
            take_all(),
        ]
        .concat());
        let b = bundle_of(&r.outcome);
        let parsed = pezate_config_apply::from_setup::parse_bundle(b.as_ref()).unwrap();
        assert_eq!(parsed.ai_key.as_ref().unwrap().bytes(), second.as_bytes());
        assert!(!contains(&r.ai.wire(), KEY.as_bytes()));
        assert!(!contains(b.as_ref(), KEY.as_bytes()));
        assert!(!contains(&r.term.borrow().out, second.as_bytes()));
        // Part of a new key typed, then Esc: the key before stays.
        let r = run([
            to_key(),
            field(KEY),
            vec![esc(), ty(b"sk-half"), esc(), ty(key::ENTER), ty(key::ENTER)],
            field(MODEL),
            pick(1),
            send(),
            take_all(),
        ]
        .concat());
        let b = bundle_of(&r.outcome);
        let parsed = pezate_config_apply::from_setup::parse_bundle(b.as_ref()).unwrap();
        assert_eq!(parsed.ai_key.as_ref().unwrap().bytes(), KEY.as_bytes());
    }

    /// Refused answers are counted for each question over all its
    /// visits: going back does not give three more tries.
    #[test]
    fn going_back_does_not_reset_the_refused_answers() {
        let bad = field("with space");
        let r = run([
            to_key(),
            bad.clone(),
            vec![esc(), ty(key::ENTER)],
            bad.clone(),
            bad,
        ]
        .concat());
        stopped_with(&r, stop::TOO_MANY_TRIES);
        assert!(r.ai.sent.is_empty());
    }

    /// Once the facts are sent nothing goes back: Esc on the page of the
    /// changes asks before stopping (tested above), and Esc while the
    /// answer is awaited does nothing (tested with the wait). Esc with
    /// a key right behind it is not a lone Esc: at the consent page it
    /// goes nowhere and sends nothing.
    #[test]
    fn an_esc_with_a_key_behind_it_neither_goes_back_nor_answers() {
        for behind in [
            vec![ty(b"\x1by")],
            vec![ty(b"\x1b"), Step::Fast(key::ENTER.to_vec())],
            vec![ty(b"\x1b[B\r")],
        ] {
            let r = run([to_consent(), vec![ty(key::END)], behind.clone()].concat());
            stopped_with(&r, stop::CANCELLED);
            assert!(r.ai.sent.is_empty(), "{behind:?}");
            let all = r.term.borrow().plain();
            let after = &all[all.find(t::CONSENT_QUESTION).unwrap()..];
            assert!(!after.contains("> (*) Protect-1"), "{behind:?}: {after}");
        }
    }

    /// The page gone back to is drawn before the input is dropped, so
    /// what was typed right behind the Esc ("back, then y") answers
    /// nothing there.
    #[test]
    fn typed_ahead_input_is_dropped_after_the_page_gone_back_to_is_drawn() {
        let r = run([to_key(), field(KEY), vec![esc(), ty(b"x")]].concat());
        let s = r.term.borrow();
        let text = String::from_utf8_lossy(&s.out).into_owned();
        // The key's page drawn after the Esc (with the line that a key
        // was received), then drawn again with the star of the x.
        let model = text.rfind(t::MODEL_PROMPT.trim_end()).unwrap();
        let drawn = model + text[model..].find(t::KEY_KEPT_LINE).unwrap();
        let moved = drawn + text[drawn..].find("> *").unwrap();
        assert!(
            s.discarded_at.iter().any(|at| *at > drawn && *at < moved),
            "{:?} {drawn} {moved}",
            s.discarded_at
        );
    }

    /// The texts of going back, as the UX note writes them.
    #[test]
    fn the_back_texts_are_exact() {
        let cases = [
            (
                t::KEY_KEPT_LINE,
                "A key was received. Press Enter to keep it, or type a new one.",
                "\u{30ad}\u{30fc}\u{306f}\u{53d7}\u{3051}\u{53d6}\u{3063}\u{3066}\u{3042}\u{308a}\u{307e}\u{3059}\u{3002}\u{305d}\u{306e}\u{307e}\u{307e}\u{4f7f}\u{3046}\u{306a}\u{3089} Enter\u{3001}\u{5909}\u{3048}\u{308b}\u{306a}\u{3089}\u{65b0}\u{3057}\u{3044}\u{30ad}\u{30fc}\u{3092}\u{5165}\u{529b}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}",
            ),
            (
                t::KEY_ERASED_LINE,
                "The endpoint changed, so the earlier API key was erased. Type the API key for \
                 the new endpoint.",
                "\u{30a8}\u{30f3}\u{30c9}\u{30dd}\u{30a4}\u{30f3}\u{30c8}\u{304c}\u{5909}\u{308f}\u{3063}\u{305f}\u{306e}\u{3067}\u{3001}\u{524d}\u{306e} API \u{30ad}\u{30fc}\u{306f}\u{6d88}\u{3057}\u{307e}\u{3057}\u{305f}\u{3002}\u{65b0}\u{3057}\u{3044}\u{30a8}\u{30f3}\u{30c9}\u{30dd}\u{30a4}\u{30f3}\u{30c8}\u{306e} API \u{30ad}\u{30fc}\u{3092}\u{5165}\u{529b}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}",
            ),
            (
                t::CONSENT_NO_BACK,
                "After this you cannot go back to the earlier answers.",
                "\u{9001}\u{3063}\u{305f}\u{5f8c}\u{306f}\u{3001}\u{524d}\u{306e}\u{7b54}\u{3048}\u{306b}\u{623b}\u{308c}\u{307e}\u{305b}\u{3093}\u{3002}",
            ),
            (
                t::STOP_AFTER_SENT,
                "The facts were already sent, so you cannot go back. To change an earlier \
                 answer, stop and start the setup again.",
                "\u{4e8b}\u{5b9f}\u{306f}\u{3082}\u{3046}\u{9001}\u{3063}\u{305f}\u{306e}\u{3067}\u{3001}\u{524d}\u{306b}\u{306f}\u{623b}\u{308c}\u{307e}\u{305b}\u{3093}\u{3002}\u{524d}\u{306e}\u{7b54}\u{3048}\u{3092}\u{5909}\u{3048}\u{308b}\u{306b}\u{306f}\u{3001}\u{3084}\u{3081}\u{3066}\u{30bb}\u{30c3}\u{30c8}\u{30a2}\u{30c3}\u{30d7}\u{3092}\u{59cb}\u{3081}\u{76f4}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}",
            ),
        ];
        for (text, en, ja) in cases {
            assert_eq!(text, en);
            assert_eq!(t::tr(Lang::Ja, text), ja);
            assert_eq!(t::tr(Lang::De, text), en);
        }
        // "Send" carries the line that there is no way back.
        let menu = flow::consent_menu(Lang::En);
        let send = menu.choices.iter().find(|c| c.answer == "y").unwrap();
        assert_eq!(send.detail, [t::CONSENT_NO_BACK.to_string()]);
        let r = run([to_consent(), vec![ty(key::END)]].concat());
        let all = r.term.borrow().plain();
        assert!(
            all.contains(&format!("      {}", t::CONSENT_NO_BACK)),
            "{all}"
        );
    }

    #[test]
    fn every_step_has_its_help() {
        for step in [
            t::STEP_LANGUAGE,
            t::STEP_SERVICE,
            t::STEP_LEVEL,
            t::STEP_CONSENT,
            t::STEP_CHANGES,
        ] {
            assert!(!t::step_help(step).is_empty(), "{step}");
        }
        let r = run(vec![ty(key::F1)]);
        let text = r.term.borrow().plain();
        assert!(text.contains("The AI service that pezate asks"), "{text}");
    }

    // -------------------------------------------- back after sending

    /// A second answer, other than [`PROPOSAL`]: one change only.
    const PROPOSAL_B: &str = r#"{"schema":"pezate-setup-proposal/1","kind":"propose","changes":[{"field":"healthcheck.settle","op":"set","value":300,"reason":"Five minutes."}],"summary":"Settle for five minutes."}"#;

    /// An AI link whose launcher starts up to `renews` new AI parts,
    /// the first answering [`PROPOSAL`] and the new ones `later`.
    fn renewing(renews: usize, later: &[&str]) -> FakeAi {
        let mut ai = FakeAi::answering(frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        ai.renews = renews;
        ai.later = later
            .iter()
            .map(|p| (frame::AI_PROPOSAL, p.as_bytes().to_vec()))
            .collect();
        ai
    }

    /// Esc on the page of the changes, then "Go back" at the question
    /// before going back (one under "Stay on this page").
    fn back_out() -> Vec<Step> {
        vec![esc(), ty(key::DOWN), ty(key::ENTER)]
    }

    fn run_renewing(ai: FakeAi, script: Vec<Step>) -> Ran {
        run_with(Language::En, SMALLEST, ai, script)
    }

    fn sent_of(frames: &[([u8; 4], Vec<u8>)], tag: [u8; 4]) -> Vec<Vec<u8>> {
        frames
            .iter()
            .filter(|(t, _)| *t == tag)
            .map(|(_, p)| p.clone())
            .collect()
    }

    fn bare(x: &str) -> String {
        x.replace('|', "").split_whitespace().collect()
    }

    /// Esc on the page of the changes, after the facts were sent, goes
    /// back to the consent page: the AI's answer is dropped, the page
    /// says so and starts on "Do not send", a new AI part is asked for
    /// and, after Send, gets the same request; only its answer goes
    /// into the bundle.
    #[test]
    fn esc_after_sending_drops_the_answer_and_asks_a_new_ai_part() {
        let script = [to_consent(), send(), back_out(), send(), take_all()].concat();
        let r = run_renewing(renewing(3, &[PROPOSAL_B]), script);
        // One new AI part; the old one got the request once, the new one
        // the same bytes again.
        assert_eq!(r.ai.rounds.len(), 1);
        let straight = run(whole());
        assert_eq!(r.ai.rounds[0], straight.ai.sent);
        assert_eq!(r.ai.sent, straight.ai.sent);
        // The bundle is the one of the second answer alone.
        let b = run_sized(Language::En, SMALLEST, PROPOSAL_B, whole());
        assert_eq!(
            bundle_of(&r.outcome).as_ref(),
            bundle_of(&b.outcome).as_ref()
        );
        assert!(!contains(bundle_of(&r.outcome).as_ref(), b"nginx.service"));
        let all = r.term.borrow().plain();
        // The first consent page says that going back stays possible.
        let first = &all[..all.find("Change 1 of 4").unwrap()];
        assert!(
            bare(first).contains(&bare(t::CONSENT_BACK_AGAIN)),
            "{first}"
        );
        assert!(!first.contains(t::ANSWER_DROPPED_LINE), "{first}");
        // The page of the changes offers Esc Back.
        let changes = last_page_with(&all, "Change 1 of 4");
        assert!(changes.contains(st::KEYS_CHECKS_BACK), "{changes}");
        // The consent page again: the line, then "Do not send" first.
        let again = &all[all.find("Change 1 of 4").unwrap()..];
        let again = &again[..again.find("Change 1 of 2").unwrap()];
        assert!(
            bare(again).contains(&bare(t::ANSWER_DROPPED_LINE)),
            "{again}"
        );
        let on = |x: &str| again.find(x).unwrap_or_else(|| panic!("{x}: {again}"));
        assert!(on("> (*) Do not send") < on("> (*) Send"), "{again}");
        assert!(!r.term.borrow().plain().contains(st::STOP_QUESTION));
    }

    /// Back at the consent page, the consent is asked again: Enter
    /// alone there ("Do not send") sends nothing to the new AI part and
    /// stops as declined. What was chosen on the page of the changes
    /// before going back is not kept: every box is checked again.
    #[test]
    fn the_consent_is_asked_again_and_no_choice_of_the_old_answer_is_kept() {
        let script = [to_consent(), send(), back_out(), pick(0)].concat();
        let r = run_renewing(renewing(3, &[PROPOSAL]), script);
        stopped_with(&r, stop::DECLINED);
        assert_eq!(r.ai.rounds.len(), 1);
        assert!(r.ai.sent.is_empty(), "nothing went to the new AI part");
        // The last box unchecked, then Esc; the same answer again, all
        // taken: the bundle of a straight run.
        let script = [
            to_consent(),
            send(),
            vec![ty(key::END), ty(b" ")],
            back_out(),
            send(),
            take_all(),
        ]
        .concat();
        let r = run_renewing(renewing(3, &[PROPOSAL]), script);
        let straight = run(whole());
        assert_eq!(
            bundle_of(&r.outcome).as_ref(),
            bundle_of(&straight.outcome).as_ref()
        );
        let all = r.term.borrow().plain();
        let last = &all[all.rfind("answer was dropped").unwrap()..];
        assert!(!last.contains("[ ] Change"), "{last}");
    }

    /// After sending, Esc goes on back from the consent page as before
    /// it: a model changed there is the one the new AI part gets and the
    /// one written; the old one is in neither.
    #[test]
    fn going_further_back_after_sending_asks_every_page_again() {
        let script = [
            to_consent(),
            send(),
            // The changes, the consent, the level: back to the model.
            back_out(),
            vec![esc(), esc()],
            vec![ty(key::END), ty(key::BACKSPACE), ty(b"9"), ty(key::ENTER)],
            vec![ty(key::END), ty(key::ENTER)],
            send(),
            take_all(),
        ]
        .concat();
        let r = run_renewing(renewing(3, &[PROPOSAL]), script);
        let b = bundle_of(&r.outcome);
        assert_eq!(
            sent_of(&r.ai.rounds[0], frame::AI_MODEL),
            [MODEL.as_bytes()]
        );
        assert_eq!(sent_of(&r.ai.sent, frame::AI_MODEL), [b"test-model-9"]);
        assert!(contains(b.as_ref(), b"test-model-9"));
        assert!(!contains(b.as_ref(), MODEL.as_bytes()));
    }

    /// After sending, an endpoint changed by one character wipes the key
    /// and says so: Enter alone then stops without the AI, and nothing
    /// goes to the new AI part. A new key is the only one the new AI part
    /// and the bundle get. Another service drops the key, the endpoint
    /// and the model.
    #[test]
    fn after_sending_a_changed_endpoint_or_service_erases_the_key() {
        // The changes, the consent, the level, the model, the key: back
        // to the endpoint.
        let to_endpoint = [
            to_consent(),
            send(),
            back_out(),
            vec![esc(), esc(), esc(), esc()],
        ]
        .concat();
        let changed = [
            to_endpoint.clone(),
            vec![ty(key::BACKSPACE), ty(b"2"), ty(key::ENTER)],
        ]
        .concat();
        let r = run_renewing(
            renewing(3, &[PROPOSAL]),
            [changed.clone(), vec![ty(key::ENTER)]].concat(),
        );
        stopped_with(&r, stop::NO_KEY);
        assert!(r.ai.sent.is_empty());
        let page = last_page_with(&r.term.borrow().plain(), "AI API key");
        assert!(bare(&page).contains(&bare(t::KEY_ERASED_LINE)), "{page}");
        assert!(!page.contains(t::KEY_KEPT_LINE), "{page}");
        // A new key: the new AI part gets it and the changed endpoint.
        let second = "sk-test-second-key-after-sending";
        let r = run_renewing(
            renewing(3, &[PROPOSAL]),
            [
                changed,
                field(second),
                vec![ty(key::END), ty(key::ENTER)],
                vec![ty(key::END), ty(key::ENTER)],
                send(),
                take_all(),
            ]
            .concat(),
        );
        let b = bundle_of(&r.outcome);
        let parsed = pezate_config_apply::from_setup::parse_bundle(b.as_ref()).unwrap();
        assert_eq!(parsed.ai_key.as_ref().unwrap().bytes(), second.as_bytes());
        assert_eq!(sent_of(&r.ai.sent, frame::AI_KEY), [second.as_bytes()]);
        assert_eq!(
            sent_of(&r.ai.sent, frame::AI_ENDPOINT),
            [b"https://ai.example.invalid/v2"]
        );
        assert!(!contains(&r.ai.wire(), KEY.as_bytes()));
        assert!(!contains(b.as_ref(), KEY.as_bytes()));
        // Another service (OpenAI): no key kept, the model asked again.
        let openai_key = "sk-test-openai-key-after-sending";
        let r = run_renewing(
            renewing(3, &[PROPOSAL]),
            [
                to_endpoint,
                vec![esc()],
                vec![ty(key::END), ty(key::UP), ty(key::UP), ty(key::ENTER)],
                field(openai_key),
                field("gpt-test-model"),
                vec![ty(key::END), ty(key::ENTER)],
                send(),
                take_all(),
            ]
            .concat(),
        );
        let b = bundle_of(&r.outcome);
        let all = r.term.borrow().plain();
        let key_page = last_page_with(&all, "API key for OpenAI");
        assert!(!key_page.contains(t::KEY_KEPT_LINE), "{key_page}");
        assert_eq!(sent_of(&r.ai.sent, frame::AI_KEY), [openai_key.as_bytes()]);
        assert_eq!(
            sent_of(&r.ai.sent, frame::AI_ENDPOINT),
            [crate::OPENAI_ENDPOINT.as_bytes()]
        );
        assert_eq!(sent_of(&r.ai.sent, frame::AI_MODEL), [b"gpt-test-model"]);
        assert!(!contains(&r.ai.wire(), KEY.as_bytes()));
        assert!(!contains(b.as_ref(), KEY.as_bytes()));
        assert!(!contains(b.as_ref(), MODEL.as_bytes()));
    }

    /// While the new AI part works, Esc does nothing, as for the first.
    #[test]
    fn esc_does_nothing_while_the_new_ai_part_works() {
        let hour = || Step::Idle(std::time::Duration::from_secs(3600));
        let mut ai = renewing(3, &[PROPOSAL]);
        ai.later_busy = 3;
        let escs = vec![
            Step::Fast(b"\x1b".to_vec()),
            Step::Fast(b"\x1b".to_vec()),
            hour(),
        ];
        let script = [to_consent(), send(), back_out(), send(), escs, take_all()].concat();
        let r = run_renewing(ai, script);
        bundle_of(&r.outcome);
        assert_eq!(r.ai.rounds.len(), 1);
        let all = r.term.borrow().plain();
        assert!(!all.contains(st::STOP_QUESTION), "{all}");
        assert!(all.contains("Waiting for the AI service: 0:00"), "{all}");
    }

    /// When the launcher may start no more AI parts, the consent page
    /// says that there is no way back after Send, and Esc on the page
    /// of the changes asks before stopping, as before.
    #[test]
    fn at_the_limit_there_is_no_way_back_after_sending() {
        let script = [
            to_consent(),
            send(),
            back_out(),
            send(),
            vec![esc(), ty(key::ENTER)],
            take_all(),
        ]
        .concat();
        let r = run_renewing(renewing(1, &[PROPOSAL]), script);
        bundle_of(&r.outcome);
        assert_eq!(r.ai.rounds.len(), 1);
        let all = r.term.borrow().plain();
        let second = &all[all.find("answer was dropped").unwrap()..];
        assert!(bare(second).contains(&bare(t::CONSENT_NO_BACK)), "{second}");
        assert!(
            !bare(second).contains(&bare(t::CONSENT_BACK_AGAIN)),
            "{second}"
        );
        let changes = &second[second.find("Change 1 of 4").unwrap()..];
        assert!(changes.contains(st::KEYS_CHECKS), "{changes}");
        assert!(!changes.contains(st::KEYS_CHECKS_BACK), "{changes}");
        assert!(
            bare(changes).contains(&bare(t::STOP_AFTER_SENT)),
            "{changes}"
        );
        assert!(changes.contains(st::STOP_QUESTION), "{changes}");
        // With no launcher to ask (the fakes before), the same.
        let r = run(whole());
        let all = r.term.borrow().plain();
        assert!(bare(&all).contains(&bare(t::CONSENT_NO_BACK)));
        assert!(!all.contains(st::KEYS_CHECKS_BACK));
    }

    /// When the launcher gives no new AI part, the setup ends with a
    /// line that says so and the terminal is as it was.
    #[test]
    fn no_new_ai_part_ends_the_setup() {
        let mut ai = renewing(3, &[PROPOSAL]);
        ai.renew_fails = true;
        let idle = Step::Idle(std::time::Duration::from_secs(1));
        let r = run_renewing(ai, [to_consent(), send(), back_out(), vec![idle]].concat());
        stopped_with(&r, stop::AI_FAILED);
        assert_eq!(r.term.borrow().mode, COOKED);
        let after = r.term.borrow().after_leaving();
        assert!(
            bare(&after).contains(&bare(t::RENEW_FAILED_LINE)),
            "{after}"
        );
        assert!(r.ai.sent.is_empty());
    }

    /// The line form never goes back after sending and never asks for
    /// a new AI part.
    #[test]
    fn the_line_form_does_not_renew() {
        let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
        let mut ai = renewing(3, &[PROPOSAL_B]);
        let lines = flow::run(&start(Language::En, None), &mut term, &mut ai);
        bundle_of(&lines);
        assert!(ai.rounds.is_empty());
        assert!(!term.out.contains(t::CONSENT_BACK_AGAIN));
    }

    /// The new texts of going back after sending, in English and in
    /// Japanese; the other tables hold the English text.
    #[test]
    fn the_texts_of_going_back_after_sending_are_exact() {
        // The texts say 3: the limit of the launcher.
        assert_eq!(crate::AI_RENEW_MAX, 3);
        let cases = [
            (
                t::CONSENT_BACK_AGAIN,
                "You can still go back after this, but the AI service's answer is then dropped.",
                "\u{9001}\u{3063}\u{305f}\u{5f8c}\u{3082}\u{623b}\u{308c}\u{307e}\u{3059}\u{304c}\u{3001}\u{305d}\u{306e}\u{3068}\u{304d}\u{306f} AI \u{306e}\u{30b5}\u{30fc}\u{30d3}\u{30b9}\u{306e}\u{7b54}\u{3048}\u{304c}\u{6d88}\u{3048}\u{307e}\u{3059}\u{3002}",
            ),
            (
                t::ANSWER_DROPPED_LINE,
                "You went back, so the AI service's answer was dropped. Choose Send to send the facts again and get a new one.",
                "\u{524d}\u{306e}\u{753b}\u{9762}\u{306b}\u{623b}\u{3063}\u{305f}\u{306e}\u{3067}\u{3001}AI \u{306e}\u{30b5}\u{30fc}\u{30d3}\u{30b9}\u{306e}\u{7b54}\u{3048}\u{306f}\u{6d88}\u{3048}\u{307e}\u{3057}\u{305f}\u{3002}\u{300c}\u{9001}\u{308b}\u{300d}\u{3092}\u{9078}\u{3076}\u{3068}\u{3001}\u{4e8b}\u{5b9f}\u{3092}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{9001}\u{3063}\u{3066}\u{65b0}\u{3057}\u{3044}\u{7b54}\u{3048}\u{3092}\u{53d7}\u{3051}\u{53d6}\u{308a}\u{307e}\u{3059}\u{3002}",
            ),
            (
                t::RENEW_FAILED_LINE,
                "A new AI part could not be started, so the setup stops here. Nothing was written.",
                "\u{65b0}\u{3057}\u{3044} AI \u{306e}\u{90e8}\u{54c1}\u{3092}\u{8d77}\u{52d5}\u{3067}\u{304d}\u{306a}\u{304b}\u{3063}\u{305f}\u{306e}\u{3067}\u{3001}\u{30bb}\u{30c3}\u{30c8}\u{30a2}\u{30c3}\u{30d7}\u{3092}\u{3053}\u{3053}\u{3067}\u{6b62}\u{3081}\u{307e}\u{3059}\u{3002}\u{4f55}\u{3082}\u{66f8}\u{304d}\u{8fbc}\u{3093}\u{3067}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}",
            ),
            (
                t::CONSENT_NO_BACK_USED,
                "The facts can be sent again 3 times in one setup, and this is the third. After you choose Send, you cannot go back.",
                "\u{4e8b}\u{5b9f}\u{3092}\u{9001}\u{308a}\u{76f4}\u{305b}\u{308b}\u{306e}\u{306f} 1 \u{56de}\u{306e}\u{30bb}\u{30c3}\u{30c8}\u{30a2}\u{30c3}\u{30d7}\u{3067} 3 \u{56de}\u{307e}\u{3067}\u{3067}\u{3001}\u{4eca}\u{56de}\u{304c} 3 \u{56de}\u{76ee}\u{3067}\u{3059}\u{3002}\u{300c}\u{9001}\u{308b}\u{300d}\u{3092}\u{9078}\u{3093}\u{3060}\u{5f8c}\u{306f}\u{3001}\u{623b}\u{308c}\u{307e}\u{305b}\u{3093}\u{3002}",
            ),
            (
                t::NO_BACK_LEFT_LINE,
                "You cannot go back from here: the facts can be sent again 3 times in one setup, and all 3 are used. To change an earlier answer, press Ctrl-C to stop (nothing is written), then run pezate setup again.",
                "\u{3053}\u{3053}\u{304b}\u{3089}\u{306f}\u{623b}\u{308c}\u{307e}\u{305b}\u{3093}\u{3002}\u{4e8b}\u{5b9f}\u{3092}\u{9001}\u{308a}\u{76f4}\u{305b}\u{308b}\u{306e}\u{306f} 1 \u{56de}\u{306e}\u{30bb}\u{30c3}\u{30c8}\u{30a2}\u{30c3}\u{30d7}\u{3067} 3 \u{56de}\u{307e}\u{3067}\u{3067}\u{3001}3 \u{56de}\u{3068}\u{3082}\u{4f7f}\u{3044}\u{307e}\u{3057}\u{305f}\u{3002}\u{524d}\u{306e}\u{7b54}\u{3048}\u{3092}\u{5909}\u{3048}\u{308b}\u{306b}\u{306f}\u{3001}Ctrl-C \u{3067}\u{3084}\u{3081}\u{3066}\u{ff08}\u{4f55}\u{3082}\u{66f8}\u{304d}\u{8fbc}\u{307f}\u{307e}\u{305b}\u{3093}\u{ff09}\u{3001}\u{3082}\u{3046}\u{4e00}\u{5ea6} pezate setup \u{3092}\u{5b9f}\u{884c}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}",
            ),
            (
                t::BACK_QUESTION,
                "Go back? The AI service's answer and your choices on this page are dropped. To get a new answer, the facts are sent again, and your AI service may charge for it.",
                "\u{524d}\u{306e}\u{753b}\u{9762}\u{306b}\u{623b}\u{308a}\u{307e}\u{3059}\u{304b}? AI \u{306e}\u{30b5}\u{30fc}\u{30d3}\u{30b9}\u{306e}\u{7b54}\u{3048}\u{3068}\u{3001}\u{3053}\u{306e}\u{753b}\u{9762}\u{3067}\u{9078}\u{3093}\u{3060}\u{5185}\u{5bb9}\u{306f}\u{6d88}\u{3048}\u{307e}\u{3059}\u{3002}\u{65b0}\u{3057}\u{3044}\u{7b54}\u{3048}\u{3092}\u{5f97}\u{308b}\u{306b}\u{306f}\u{4e8b}\u{5b9f}\u{3092}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{9001}\u{308b}\u{305f}\u{3081}\u{3001}AI \u{306e}\u{30b5}\u{30fc}\u{30d3}\u{30b9}\u{306e}\u{6599}\u{91d1}\u{304c}\u{307e}\u{305f}\u{304b}\u{304b}\u{308b}\u{3053}\u{3068}\u{304c}\u{3042}\u{308a}\u{307e}\u{3059}\u{3002}",
            ),
            (
                t::BACK_STAY,
                "Stay on this page",
                "\u{3053}\u{306e}\u{753b}\u{9762}\u{306b}\u{6b8b}\u{308b}",
            ),
            (
                t::BACK_GO,
                "Go back",
                "\u{524d}\u{306e}\u{753b}\u{9762}\u{306b}\u{623b}\u{308b}",
            ),
            (
                t::RENEW_STARTING_LINE,
                "Starting a new AI part. This can take up to 15 seconds.",
                "\u{65b0}\u{3057}\u{3044} AI \u{306e}\u{90e8}\u{54c1}\u{3092}\u{8d77}\u{52d5}\u{3057}\u{3066}\u{3044}\u{307e}\u{3059}\u{3002}15 \u{79d2}\u{307b}\u{3069}\u{304b}\u{304b}\u{308b}\u{3053}\u{3068}\u{304c}\u{3042}\u{308a}\u{307e}\u{3059}\u{3002}",
            ),
        ];
        for (text, en, ja) in cases {
            assert_eq!(text, en);
            assert_eq!(t::tr(Lang::Ja, text), ja);
            assert_eq!(t::tr(Lang::De, text), en);
        }
        let menu = flow::consent_menu_for(Lang::Ja, flow::AfterSend::BackAgain);
        let sending = menu.choices.iter().find(|c| c.answer == "y").unwrap();
        assert_eq!(
            sending.detail,
            [t::tr(Lang::Ja, t::CONSENT_BACK_AGAIN).to_string()]
        );
        // In Japanese on the pages: the line and the hints.
        let script = [to_consent(), send(), back_out(), vec![ty(key::END)]].concat();
        let r = run_with(Language::Ja, SMALLEST, renewing(3, &[PROPOSAL]), script);
        let all = r.term.borrow().plain();
        assert!(
            bare(&all).contains(&bare(t::tr(Lang::Ja, t::ANSWER_DROPPED_LINE))),
            "{all}"
        );
        assert!(
            all.contains(st::tr(Lang::Ja, st::KEYS_CHECKS_BACK)),
            "{all}"
        );
    }

    /// Esc on the page of the changes asks first, over the page, in
    /// the form of the question before stopping: "Stay on this page"
    /// first. Staying keeps the answer and the boxes as they were and
    /// asks nothing of the launcher; only "Go back" asks it, once.
    #[test]
    fn esc_on_the_changes_asks_first_and_staying_keeps_everything() {
        // The last box unchecked, Esc, Enter on "Stay on this page",
        // Enter: the bundle of the same page answered without Esc.
        let unchecked = vec![ty(key::END), ty(b" ")];
        let script = [
            to_consent(),
            send(),
            unchecked.clone(),
            vec![esc(), ty(key::ENTER), ty(key::ENTER)],
        ]
        .concat();
        let r = run_renewing(renewing(3, &[PROPOSAL]), script);
        let plain = run_renewing(
            renewing(3, &[PROPOSAL]),
            [to_consent(), send(), unchecked, vec![ty(key::ENTER)]].concat(),
        );
        assert_eq!(
            bundle_of(&r.outcome).as_ref(),
            bundle_of(&plain.outcome).as_ref()
        );
        assert!(r.ai.rounds.is_empty(), "nothing went to root");
        let all = r.term.borrow().plain();
        let asked = last_page_with(&all, "Go back?");
        assert!(bare(&asked).contains(&bare(t::BACK_QUESTION)), "{asked}");
        let on = |x: &str| asked.find(x).unwrap_or_else(|| panic!("{x}: {asked}"));
        assert!(
            on(&format!("> (*) {}", t::BACK_STAY)) < on(&format!("( ) {}", t::BACK_GO)),
            "{asked}"
        );
        assert!(!all.contains(st::STOP_QUESTION), "{all}");
        assert!(!all.contains(t::RENEW_STARTING_LINE), "{all}");
        // "Go back": the launcher is asked once for a new AI part.
        let script = [to_consent(), send(), back_out(), pick(0)].concat();
        let r = run_renewing(renewing(3, &[PROPOSAL]), script);
        stopped_with(&r, stop::DECLINED);
        assert_eq!(r.ai.rounds.len(), 1);
        assert_eq!(r.ai.renews, 2);
    }

    /// While root starts the new AI part, the page says so.
    #[test]
    fn a_line_shows_while_the_new_ai_part_starts() {
        let script = [to_consent(), send(), back_out(), send(), take_all()].concat();
        let r = run_renewing(renewing(3, &[PROPOSAL]), script);
        bundle_of(&r.outcome);
        let all = r.term.borrow().plain();
        let starting = all
            .find(t::RENEW_STARTING_LINE)
            .unwrap_or_else(|| panic!("{all}"));
        let dropped = all.find("answer was dropped").unwrap();
        assert!(starting < dropped, "{all}");
        // Not on the consent page that follows.
        let again = last_page_with(&all, "answer was dropped");
        assert!(!again.contains(t::RENEW_STARTING_LINE), "{again}");
    }

    /// After the third time back, the consent page says that Send has
    /// no way back this time, and the page of the changes says first
    /// why its key line has no Esc Back; before that, neither shows.
    /// On the smallest terminal.
    #[test]
    fn after_three_times_back_the_pages_say_why_there_is_no_way_back() {
        let max = crate::AI_RENEW_MAX;
        let mut script = [to_consent(), send()].concat();
        for _ in 0..max {
            script.extend(back_out());
            script.extend(send());
        }
        script.extend(vec![esc(), ty(key::ENTER)]);
        script.extend(take_all());
        let r = run_renewing(renewing(max, &[PROPOSAL; 3]), script);
        bundle_of(&r.outcome);
        assert_eq!(r.ai.rounds.len(), max);
        let all = r.term.borrow().plain();
        let last = &all[all.rfind("answer was dropped").unwrap()..];
        let before = &all[..all.rfind("answer was dropped").unwrap()];
        assert!(
            bare(last).contains(&bare(t::CONSENT_NO_BACK_USED)),
            "{last}"
        );
        assert!(!bare(last).contains(&bare(t::CONSENT_BACK_AGAIN)), "{last}");
        assert!(!bare(last).contains(&bare(t::CONSENT_NO_BACK)), "{last}");
        let changes = &last[last.find("You cannot go back from here").unwrap()..];
        assert!(
            bare(changes).starts_with(&bare(t::NO_BACK_LEFT_LINE)),
            "{changes}"
        );
        assert!(changes.contains(st::KEYS_CHECKS), "{changes}");
        assert!(!changes.contains(st::KEYS_CHECKS_BACK), "{changes}");
        // Esc there asks before stopping, as before.
        assert!(changes.contains(st::STOP_QUESTION), "{changes}");
        assert!(!changes.contains("Go back?"), "{changes}");
        for text in [t::CONSENT_NO_BACK_USED, t::NO_BACK_LEFT_LINE] {
            assert!(!bare(before).contains(&bare(text)), "{text}");
        }
        // Each row within 80 columns.
        for row in all.lines() {
            assert!(pezate_i18n::width(row) <= 80, "{row}");
        }
    }

    /// In Japanese: the question before going back and the lines after
    /// the third time.
    #[test]
    fn going_back_in_japanese() {
        let max = crate::AI_RENEW_MAX;
        let mut script = [to_consent(), send(), vec![esc(), ty(key::END)]].concat();
        let r = run_with(
            Language::Ja,
            SMALLEST,
            renewing(max, &[PROPOSAL]),
            script.clone(),
        );
        let all = r.term.borrow().plain();
        for text in [t::BACK_QUESTION, t::BACK_STAY, t::BACK_GO] {
            assert!(bare(&all).contains(&bare(t::tr(Lang::Ja, text))), "{all}");
        }
        script.truncate(script.len() - 2);
        for _ in 0..max {
            script.extend(back_out());
            script.extend(send());
        }
        script.push(ty(key::END));
        let r = run_with(
            Language::Ja,
            SMALLEST,
            renewing(max, &[PROPOSAL; 3]),
            script,
        );
        let all = r.term.borrow().plain();
        for text in [
            t::RENEW_STARTING_LINE,
            t::CONSENT_NO_BACK_USED,
            t::NO_BACK_LEFT_LINE,
        ] {
            assert!(bare(&all).contains(&bare(t::tr(Lang::Ja, text))), "{text}");
        }
    }

    // -------------------------------------------- the key refused

    const REFUSED_401: &[u8] = b"ai_unauthorized status=401";
    const NEW_KEY: &str = "sk-test-new-key-after-a-refusal";

    /// A launcher that starts up to `renews` new AI parts; the first AI
    /// part refuses the key with `refusal`, the new ones answer `later`
    /// in order (a refusal or a proposal).
    fn refusing(refusal: &[u8], renews: usize, later: &[(&[u8; 4], &[u8])]) -> FakeAi {
        let mut ai = FakeAi::answering(frame::AI_REFUSED, refusal);
        ai.renews = renews;
        ai.later = later.iter().map(|(t, p)| (**t, p.to_vec())).collect();
        ai
    }

    /// The pages after the key was typed again: the model and the level
    /// as they were (Enter keeps them), then Send and every change.
    fn after_new_key() -> Vec<Step> {
        [
            vec![ty(key::END), ty(key::ENTER)],
            vec![ty(key::END), ty(key::ENTER)],
            send(),
            take_all(),
        ]
        .concat()
    }

    /// HTTP 401: the setup goes back to the key's page with the reason
    /// on its `! ` line, the field empty and no line that Enter keeps a
    /// key; a new AI part is asked for (the old socket closed first);
    /// the consent page starts on "Do not send" and says that the facts
    /// are sent again; the new AI part gets the same request with the
    /// new key only; every other answer is as it was.
    #[test]
    fn a_refused_key_is_typed_again_on_the_key_page() {
        let later: &[(&[u8; 4], &[u8])] = &[(&frame::AI_PROPOSAL, PROPOSAL.as_bytes())];
        let script = [to_consent(), send(), field(NEW_KEY), after_new_key()].concat();
        let r = run_renewing(refusing(REFUSED_401, 3, later), script);
        let b = bundle_of(&r.outcome);
        // One new AI part, asked for after the old one got the request.
        assert_eq!(r.ai.rounds.len(), 1);
        assert_eq!(sent_of(&r.ai.rounds[0], frame::AI_KEY), [KEY.as_bytes()]);
        assert_eq!(sent_of(&r.ai.sent, frame::AI_KEY), [NEW_KEY.as_bytes()]);
        assert!(!contains(&r.ai.wire(), KEY.as_bytes()));
        for tag in [
            frame::AI_ENDPOINT,
            frame::AI_MODEL,
            frame::AI_LANGUAGE,
            frame::AI_FACTS,
        ] {
            assert_eq!(sent_of(&r.ai.sent, tag), sent_of(&r.ai.rounds[0], tag));
        }
        let parsed = pezate_config_apply::from_setup::parse_bundle(b.as_ref()).unwrap();
        assert_eq!(parsed.ai_key.as_ref().unwrap().bytes(), NEW_KEY.as_bytes());
        assert!(!contains(b.as_ref(), KEY.as_bytes()));
        let all = r.term.borrow().plain();
        let at = all.find("Type the API key again").unwrap();
        let top = all[..at].rfind("pezate setup").unwrap_or(0);
        let page = &all[top..];
        let page = &page[..page[20..]
            .find("pezate setup")
            .map_or(page.len(), |e| e + 20)];
        let refused = t::fill(Lang::En, t::KEY_REFUSED_LINE, &[("status", "401")]);
        assert!(
            bare(page).contains(&bare(&format!("! {refused}"))),
            "{page}"
        );
        assert!(bare(page).contains(&bare(t::KEY_AGAIN_PROMPT)), "{page}");
        assert!(!page.contains(t::KEY_KEPT_LINE), "{page}");
        // The field starts empty: no star of the refused key.
        assert!(!page.contains("> *"), "{page}");
        // The consent page again: the refusal's line, not the one of
        // going back, and "Do not send" first.
        let again = &all[all.rfind("Type the API key again").unwrap()..];
        assert!(
            bare(again).contains(&bare(t::CONSENT_AFTER_REFUSED)),
            "{again}"
        );
        assert!(
            !bare(again).contains(&bare(t::ANSWER_DROPPED_LINE)),
            "{again}"
        );
        let on = |x: &str| again.find(x).unwrap_or_else(|| panic!("{x}: {again}"));
        assert!(on("> (*) Do not send") < on("> (*) Send"), "{again}");
        assert!(bare(&all).contains(&bare(t::RENEW_STARTING_LINE)), "{all}");
    }

    /// 403 is refused the same way; the status is the one said.
    #[test]
    fn a_key_refused_with_403_is_typed_again() {
        let later: &[(&[u8; 4], &[u8])] = &[(&frame::AI_PROPOSAL, PROPOSAL.as_bytes())];
        let script = [to_consent(), send(), field(NEW_KEY), after_new_key()].concat();
        let r = run_renewing(refusing(b"ai_unauthorized status=403", 3, later), script);
        bundle_of(&r.outcome);
        let all = r.term.borrow().plain();
        let refused = t::fill(Lang::En, t::KEY_REFUSED_LINE, &[("status", "403")]);
        assert!(bare(&all).contains(&bare(&refused)), "{all}");
    }

    /// Enter alone on the key's page after a refusal neither stops nor
    /// goes on: the page stays, says that no key was typed, and nothing
    /// is sent to the new AI part. The refused key is never sent again.
    #[test]
    fn enter_alone_after_a_refusal_stays_on_the_key_page() {
        let later: &[(&[u8; 4], &[u8])] = &[(&frame::AI_PROPOSAL, PROPOSAL.as_bytes())];
        let enters = vec![ty(key::ENTER); 5];
        let script = [
            to_consent(),
            send(),
            enters,
            field(NEW_KEY),
            after_new_key(),
        ]
        .concat();
        let r = run_renewing(refusing(REFUSED_401, 3, later), script);
        bundle_of(&r.outcome);
        assert_eq!(r.ai.rounds.len(), 1);
        assert_eq!(sent_of(&r.ai.sent, frame::AI_KEY), [NEW_KEY.as_bytes()]);
        let all = r.term.borrow().plain();
        assert!(
            bare(&all).contains(&bare(&format!("! {}", t::KEY_AGAIN_EMPTY))),
            "{all}"
        );
        // Enter alone and nothing more: the setup is still on the page
        // when the keys run out, and nothing went to the new AI part.
        let script = [to_consent(), send(), vec![ty(key::ENTER); 3]].concat();
        let r = run_renewing(refusing(REFUSED_401, 3, later), script);
        assert!(r.ai.sent.is_empty(), "{:?}", r.ai.sent);
        assert!(!matches!(r.outcome, Outcome::Stop(c) if c == stop::NO_KEY));
    }

    /// Esc on the key's page after a refusal goes back one page (the
    /// endpoint, for another service) with the answers kept; going on
    /// comes back to the key's page, still asking for a new key.
    #[test]
    fn esc_after_a_refusal_goes_back_and_keeps_the_answers() {
        let later: &[(&[u8; 4], &[u8])] = &[(&frame::AI_PROPOSAL, PROPOSAL.as_bytes())];
        let script = [
            to_consent(),
            send(),
            vec![esc()],
            vec![ty(key::ENTER)],
            field(NEW_KEY),
            after_new_key(),
        ]
        .concat();
        let r = run_renewing(refusing(REFUSED_401, 3, later), script);
        bundle_of(&r.outcome);
        assert_eq!(
            sent_of(&r.ai.sent, frame::AI_ENDPOINT),
            sent_of(&r.ai.rounds[0], frame::AI_ENDPOINT)
        );
        assert_eq!(sent_of(&r.ai.sent, frame::AI_KEY), [NEW_KEY.as_bytes()]);
        let all = r.term.borrow().plain();
        let page = last_page_with(&all, "Type the API key again");
        assert!(!page.contains(t::KEY_KEPT_LINE), "{page}");
    }

    /// A refusal counts toward the same limit of new AI parts: once it
    /// is reached, a 401 ends the setup as before, with the code and the
    /// status for the root part's line. So do the line form and the
    /// other refusal codes.
    #[test]
    fn a_refusal_past_the_limit_ends_the_setup_as_before() {
        let detail = |o: &Outcome| match o {
            Outcome::StopDetail(c, d) => (c.to_string(), d.clone()),
            other => panic!("{other:?}"),
        };
        // One new AI part only: the second refusal ends the setup.
        let later: &[(&[u8; 4], &[u8])] = &[(&frame::AI_REFUSED, REFUSED_401)];
        let script = [to_consent(), send(), field(NEW_KEY), after_new_key()].concat();
        let r = run_renewing(refusing(REFUSED_401, 1, later), script);
        assert_eq!(
            detail(&r.outcome),
            (
                stop::AI_REFUSED.to_string(),
                "ai=ai_unauthorized status=401".to_string()
            )
        );
        assert_eq!(r.ai.rounds.len(), 1);
        // Gone back from the changes up to the limit: a refusal then ends.
        let mut ai = renewing(1, &[]);
        ai.later = vec![(frame::AI_REFUSED, REFUSED_401.to_vec())];
        // The terminal stays while the AI part works.
        let idle = || vec![Step::Idle(std::time::Duration::from_secs(1))];
        let r = run_renewing(
            ai,
            [to_consent(), send(), back_out(), send(), idle()].concat(),
        );
        assert_eq!(detail(&r.outcome).1, "ai=ai_unauthorized status=401");
        // Another code: as before, even while a new AI part could start.
        let r = run_renewing(
            refusing(b"ai_rate_limited status=429", 3, &[]),
            [to_consent(), send(), idle()].concat(),
        );
        assert_eq!(detail(&r.outcome).1, "ai=ai_rate_limited status=429");
        assert!(r.ai.rounds.is_empty());
        // The line form ends as before.
        let mut term = FakeTerm::new(KEY, &answers("y", &["", "", "", ""]));
        let mut ai = refusing(REFUSED_401, 3, &[]);
        let o = flow::run(&start(Language::En, None), &mut term, &mut ai);
        assert_eq!(detail(&o).1, "ai=ai_unauthorized status=401");
        assert!(ai.rounds.is_empty());
    }

    /// After a refusal, another service or another endpoint: nothing
    /// was sent to it yet, so its key's page and its consent page are
    /// the first-time ones (no word of the refusal, nor of the facts
    /// sent once). The same service picked again keeps the refusal.
    #[test]
    fn another_service_or_endpoint_after_a_refusal_starts_afresh() {
        let later: &[(&[u8; 4], &[u8])] = &[(&frame::AI_PROPOSAL, PROPOSAL.as_bytes())];
        let refused = t::fill(Lang::En, t::KEY_REFUSED_LINE, &[("status", "401")]);
        let first_time = |r: &Ran| {
            let all = r.term.borrow().plain();
            let after = &all[all.find(t::RENEW_STARTING_LINE).unwrap()..];
            // The pages after the refusal's key page (drawn again for
            // each key pressed there, until Esc).
            let later = &after[after.rfind("Type the API key again").unwrap() + 1..];
            let later = &later[later.find("pezate setup").unwrap()..];
            for text in [
                refused.as_str(),
                t::KEY_AGAIN_PROMPT,
                t::CONSENT_AFTER_REFUSED,
            ] {
                assert!(!bare(later).contains(&bare(text)), "{text}: {later}");
            }
            let consent = last_page_with(&all, "Do not send");
            assert!(
                bare(&consent).contains(&bare(t::CONSENT_BACK_AGAIN)),
                "{consent}"
            );
        };
        // Another service (Anthropic, one above the one before).
        let service = vec![esc(), esc(), ty(key::END), ty(key::UP), ty(key::ENTER)];
        let script = [
            to_consent(),
            send(),
            service,
            field(NEW_KEY),
            after_new_key(),
        ]
        .concat();
        let r = run_renewing(refusing(REFUSED_401, 3, later), script);
        bundle_of(&r.outcome);
        first_time(&r);
        assert_eq!(
            sent_of(&r.ai.sent, frame::AI_ENDPOINT),
            [crate::ANTHROPIC_ENDPOINT.as_bytes()]
        );
        assert_eq!(sent_of(&r.ai.sent, frame::AI_KEY), [NEW_KEY.as_bytes()]);
        // Another endpoint only.
        let endpoint = vec![esc(), ty(key::BACKSPACE), ty(b"2"), ty(key::ENTER)];
        let script = [
            to_consent(),
            send(),
            endpoint,
            field(NEW_KEY),
            after_new_key(),
        ]
        .concat();
        let r = run_renewing(refusing(REFUSED_401, 3, later), script);
        bundle_of(&r.outcome);
        first_time(&r);
        let mut changed = ENDPOINT[..ENDPOINT.len() - 1].to_string();
        changed.push('2');
        assert_eq!(
            sent_of(&r.ai.sent, frame::AI_ENDPOINT),
            [changed.as_bytes()]
        );
        // The same service picked again: still the refusal's pages.
        let same = vec![esc(), esc(), ty(key::END), ty(key::ENTER)];
        let script = [
            to_consent(),
            send(),
            same,
            vec![ty(key::ENTER)],
            field(NEW_KEY),
            after_new_key(),
        ]
        .concat();
        let r = run_renewing(refusing(REFUSED_401, 3, later), script);
        bundle_of(&r.outcome);
        let all = r.term.borrow().plain();
        // After the service's page (the last one that lists the
        // services), the key's page still says why the key is asked.
        let page = &all[all.rfind("Anthropic (Claude)").unwrap()..];
        assert!(bare(page).contains(&bare(&refused)), "{page}");
        assert!(bare(page).contains(&bare(t::KEY_AGAIN_PROMPT)), "{page}");
        // And the consent page that follows says the facts were sent.
        assert!(
            bare(page).contains(&bare(t::CONSENT_AFTER_REFUSED)),
            "{page}"
        );
    }

    /// The way back is used up by new AI parts for either reason: a
    /// refused key and going back from the page of the changes count
    /// together. Once 3 are used, the consent page and the page of the
    /// changes say why there is no way back; before, neither does.
    #[test]
    fn refusals_and_times_back_use_up_the_way_back_together() {
        let max = crate::AI_RENEW_MAX;
        let proposal: (&[u8; 4], &[u8]) = (&frame::AI_PROPOSAL, PROPOSAL.as_bytes());
        let refusal: (&[u8; 4], &[u8]) = (&frame::AI_REFUSED, REFUSED_401);
        let retype = || {
            [
                field(NEW_KEY),
                vec![ty(key::END), ty(key::ENTER)],
                vec![ty(key::END), ty(key::ENTER)],
            ]
            .concat()
        };
        // One refusal, then back twice; then two refusals, then back
        // once. The first AI part refuses the key in both.
        // The answers of the new AI parts, and the steps.
        type Case<'a> = (Vec<(&'a [u8; 4], &'a [u8])>, Vec<Step>);
        let cases: [Case; 2] = [
            (
                vec![proposal, proposal, proposal],
                [
                    to_consent(),
                    send(),
                    retype(),
                    send(),
                    back_out(),
                    send(),
                    back_out(),
                ]
                .concat(),
            ),
            (
                vec![refusal, proposal, proposal],
                [
                    to_consent(),
                    send(),
                    retype(),
                    send(),
                    retype(),
                    send(),
                    back_out(),
                ]
                .concat(),
            ),
        ];
        for (later, script) in cases {
            let script = [script, send(), vec![esc(), ty(key::ENTER)], take_all()].concat();
            let r = run_renewing(refusing(REFUSED_401, max, &later), script);
            bundle_of(&r.outcome);
            assert_eq!(r.ai.rounds.len(), max);
            assert_eq!(r.ai.renews, 0);
            let all = r.term.borrow().plain();
            let consent = last_page_with(&all, "Do not send");
            assert!(
                bare(&consent).contains(&bare(t::CONSENT_NO_BACK_USED)),
                "{consent}"
            );
            assert!(
                !bare(&consent).contains(&bare(t::CONSENT_BACK_AGAIN)),
                "{consent}"
            );
            let at = all.rfind("Do not send").unwrap();
            let changes = &all[at..];
            let changes = &changes[changes
                .find("You cannot go back from here")
                .unwrap_or_else(|| panic!("{changes}"))..];
            assert!(
                bare(changes).starts_with(&bare(t::NO_BACK_LEFT_LINE)),
                "{changes}"
            );
            assert!(!changes.contains(st::KEYS_CHECKS_BACK), "{changes}");
            assert!(changes.contains(st::STOP_QUESTION), "{changes}");
            // Before the third new AI part, neither line.
            let before = &all[..all.rfind(t::RENEW_STARTING_LINE).unwrap()];
            for text in [t::CONSENT_NO_BACK_USED, t::NO_BACK_LEFT_LINE] {
                assert!(!bare(before).contains(&bare(text)), "{text}");
            }
        }
        // Two new AI parts only: the way back stays, and neither line
        // shows.
        let later = [proposal, proposal];
        let script = [
            to_consent(),
            send(),
            retype(),
            send(),
            back_out(),
            send(),
            take_all(),
        ]
        .concat();
        let r = run_renewing(refusing(REFUSED_401, max, &later), script);
        bundle_of(&r.outcome);
        let all = r.term.borrow().plain();
        for text in [t::CONSENT_NO_BACK_USED, t::NO_BACK_LEFT_LINE] {
            assert!(!bare(&all).contains(&bare(text)), "{text}");
        }
    }

    /// The texts of a refused key, in English and in Japanese; the other
    /// tables hold the English text. On the smallest terminal in
    /// Japanese, the reason and the field's question are shown.
    #[test]
    fn the_texts_of_a_refused_key_are_exact() {
        let cases = [
            (
                t::KEY_REFUSED_LINE,
                "The AI service refused the API key (HTTP {status}). It may be incomplete, mistyped or revoked, or belong to another service. The key was erased and nothing was written.",
                "AI \u{306e}\u{30b5}\u{30fc}\u{30d3}\u{30b9}\u{304c} API \u{30ad}\u{30fc}\u{3092}\u{65ad}\u{308a}\u{307e}\u{3057}\u{305f}\u{ff08}HTTP {status}\u{ff09}\u{3002}\u{30ad}\u{30fc}\u{304c}\u{9014}\u{4e2d}\u{3067}\u{5207}\u{308c}\u{3066}\u{3044}\u{308b}\u{3001}\u{6253}\u{3061}\u{9593}\u{9055}\u{3048}\u{305f}\u{3001}\u{53d6}\u{308a}\u{6d88}\u{3055}\u{308c}\u{305f}\u{3001}\u{5225}\u{306e}\u{30b5}\u{30fc}\u{30d3}\u{30b9}\u{306e}\u{30ad}\u{30fc}\u{3067}\u{3042}\u{308b}\u{3001}\u{306e}\u{3069}\u{308c}\u{304b}\u{304c}\u{8003}\u{3048}\u{3089}\u{308c}\u{307e}\u{3059}\u{3002}\u{30ad}\u{30fc}\u{306f}\u{6d88}\u{3057}\u{307e}\u{3057}\u{305f}\u{3002}\u{4f55}\u{3082}\u{66f8}\u{304d}\u{8fbc}\u{3093}\u{3067}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}",
            ),
            (
                t::KEY_AGAIN_PROMPT,
                "Type the API key again (shown as * while you type). If you chose the wrong service, press Esc to go back.",
                "API \u{30ad}\u{30fc}\u{3092}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{5165}\u{529b}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{ff08}\u{5165}\u{529b}\u{3057}\u{305f}\u{6587}\u{5b57}\u{306f} * \u{3067}\u{8868}\u{793a}\u{3057}\u{307e}\u{3059}\u{ff09}\u{3002}\u{30b5}\u{30fc}\u{30d3}\u{30b9}\u{3092}\u{9078}\u{3073}\u{9593}\u{9055}\u{3048}\u{305f}\u{3068}\u{304d}\u{306f}\u{3001}Esc \u{3067}\u{623b}\u{308a}\u{307e}\u{3059}\u{3002}",
            ),
            (
                t::KEY_AGAIN_EMPTY,
                "No key was typed. Type the API key, or press Ctrl-C to stop the setup.",
                "\u{30ad}\u{30fc}\u{304c}\u{5165}\u{529b}\u{3055}\u{308c}\u{3066}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}API \u{30ad}\u{30fc}\u{3092}\u{5165}\u{529b}\u{3059}\u{308b}\u{304b}\u{3001}Ctrl-C \u{3067}\u{30bb}\u{30c3}\u{30c8}\u{30a2}\u{30c3}\u{30d7}\u{3092}\u{3084}\u{3081}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}",
            ),
            (
                t::CONSENT_AFTER_REFUSED,
                "The facts were sent once, and the AI service refused the key. Choose Send to send them again with the new key.",
                "\u{4e8b}\u{5b9f}\u{306f}\u{4e00}\u{5ea6}\u{9001}\u{308a}\u{307e}\u{3057}\u{305f}\u{304c}\u{3001}AI \u{306e}\u{30b5}\u{30fc}\u{30d3}\u{30b9}\u{304c}\u{30ad}\u{30fc}\u{3092}\u{65ad}\u{308a}\u{307e}\u{3057}\u{305f}\u{3002}\u{300c}\u{9001}\u{308b}\u{300d}\u{3092}\u{9078}\u{3076}\u{3068}\u{3001}\u{65b0}\u{3057}\u{3044}\u{30ad}\u{30fc}\u{3067}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{9001}\u{308a}\u{307e}\u{3059}\u{3002}",
            ),
        ];
        for (text, en, ja) in cases {
            assert_eq!(text, en);
            assert_eq!(t::tr(Lang::Ja, text), ja);
            assert_eq!(t::tr(Lang::De, text), en);
        }
        let later: &[(&[u8; 4], &[u8])] = &[(&frame::AI_PROPOSAL, PROPOSAL.as_bytes())];
        let script = [to_consent(), send(), vec![ty(key::ENTER)]].concat();
        let r = run_with(
            Language::Ja,
            SMALLEST,
            refusing(REFUSED_401, 3, later),
            script,
        );
        let all = r.term.borrow().plain();
        let refused = t::fill(Lang::Ja, t::KEY_REFUSED_LINE, &[("status", "401")]);
        for text in [
            refused.as_str(),
            t::tr(Lang::Ja, t::KEY_AGAIN_PROMPT),
            t::tr(Lang::Ja, t::KEY_AGAIN_EMPTY),
        ] {
            assert!(bare(&all).contains(&bare(text)), "{text}: {all}");
        }
    }

    /// The Japanese table calls the AI part "AI \u{306e}\u{90e8}\u{54c1}"
    /// (a part of pezate), never "AI \u{306e}\u{90e8}\u{5206}".
    #[test]
    fn the_japanese_texts_call_it_the_ai_part() {
        let part = "AI \u{306e}\u{90e8}\u{54c1}";
        let old = "AI \u{306e}\u{90e8}\u{5206}";
        for text in [
            t::CONSENT_SYSTEM_PROMPT,
            t::REFUSED_SENTENCE,
            t::AI_FAILED_LINE,
            t::RENEW_FAILED_LINE,
            t::RENEW_STARTING_LINE,
        ] {
            let ja = t::tr(Lang::Ja, text);
            assert!(ja.contains(part), "{ja}");
        }
        for (_, text) in t::KEYED {
            assert!(!t::tr(Lang::Ja, text).contains(old), "{text}");
        }
    }
}

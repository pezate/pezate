// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The dialogue, over a [`Ui`] and an [`AiLink`] that the binary
//! implements with the descriptors the launcher gave and the tests with
//! fakes. See the crate documentation for the order.

use pezate_config::ai::{language_name_ok, model_name_ok, parse_endpoint};
use pezate_config::level_offer::{level_offer, LevelFacts, Withheld};
use pezate_config::{Config, Declaration, Language, ProtectionLevel};
use pezate_config_diff::{Diff, MAX_MARKED_LINES};
use pezate_setup_proposal::{Applied, Change, Field, Inventory, Op, Proposal, Value, MAX_CHANGES};

use crate::bundle;
use crate::facts::{self, Facts};
use crate::frame::{self, FrameError};
use crate::secret::Secret;
use crate::term::Term;
use crate::texts::{self as t, fill, stop, tr};
use crate::ui::{
    Cancelled, ChangeItem, LineUi, Menu, MenuChoice, MenuKey, Nav, Reason, ResultLine, Ui,
};
use crate::{
    AFTER_ANSWER_MARGIN, ANSWER_TIMEOUT, ANTHROPIC_DEFAULT_MODEL, ANTHROPIC_ENDPOINT, FORMAT,
    KEY_MAX, OPENAI_ENDPOINT, TRIES,
};
use pezate_i18n::Lang;

pub use crate::ui::{wrap_width, yes_no, QUIET_BEFORE_READ};

/// What the launcher sent before the dialogue.
#[derive(Debug)]
pub struct Start {
    /// The language chosen at the entry (`HELO`).
    pub language: Language,
    /// The inspector's output, unchanged (`FACT`).
    pub facts: Vec<u8>,
    /// The current `pezate.toml` (`CONF`), or `None` (`NOCF`).
    pub config: Option<Vec<u8>>,
}

/// The AI part's socket.
pub trait AiLink {
    /// Write one frame.
    fn send(&mut self, tag: [u8; 4], payload: &[u8]) -> Result<(), ()>;
    /// `shutdown(SHUT_WR)`: the AI part reads end of file.
    fn finish_sending(&mut self) -> Result<(), ()>;
    /// Read the next frame of the AI part: `ARTY` (at most once, before
    /// the answer), then the one answer frame, `PROP` or `RFSD`. Every
    /// call waits until the same end, set by the first one.
    fn receive(&mut self) -> Result<([u8; 4], Secret), FrameError>;
    /// The time left until the front's own end ([`crate::FRONT_DEADLINE`]
    /// from its start), which also bounds the wait for the answer.
    fn time_left(&self) -> std::time::Duration;
    /// Wait at most `within` for the next frame of the AI part to
    /// begin: `true` when [`AiLink::receive`] will not wait long any
    /// more (a frame is there, the other end is gone, or the time for
    /// the answer is over), `false` when `within` passed first. Used
    /// only to show that the program waits; `true` at once is always
    /// right.
    fn answer_within(&mut self, _within: std::time::Duration) -> bool {
        true
    }
    /// Whether [`AiLink::renew`] may be asked: the launcher can start a
    /// new AI part for this front, and did so fewer than
    /// [`crate::AI_RENEW_MAX`] times. `false` when there is no
    /// launcher to ask.
    fn can_renew(&self) -> bool {
        false
    }
    /// Close the socket to this AI part (nothing more of it is read),
    /// ask the launcher for a new AI part, and take the socket to it
    /// in its place. The launcher stops the AI part before and checks
    /// that it is gone before it starts the new one, so that no two
    /// AI parts are alive at once. `Err`: the setup ends.
    fn renew(&mut self) -> Result<(), ()> {
        Err(())
    }
}

/// How the dialogue ended.
#[derive(Debug)]
pub enum Outcome {
    /// The bundle for the launcher (`BNDL`).
    Bundle(Secret),
    /// The reason code for the launcher (`STOP`).
    Stop(&'static str),
    /// The reason code and its detail ([`crate::frame::stop_detail`]) for
    /// the launcher (`STOP` with `<code> <detail>`).
    StopDetail(&'static str, String),
}

type Step<T> = Result<T, Outcome>;

fn cancelled(_: Cancelled) -> Outcome {
    Outcome::Stop(stop::CANCELLED)
}

/// How a question before anything is sent was left without its answer.
#[derive(Debug)]
enum Left {
    /// The person went back one page (Esc, on the pages only).
    Back,
    /// The dialogue ends.
    Out(Outcome),
}

impl From<Outcome> for Left {
    fn from(o: Outcome) -> Left {
        Left::Out(o)
    }
}

/// The answer of a question before anything is sent, or how it was
/// left.
type Moved<T> = Result<T, Left>;

/// Write one of pezate's own lines, wrapped, and a line end. Every line
/// of pezate's own text goes through here; the AI's lines and the exact
/// bytes of the facts go through [`say_raw`].
fn say(ui: &mut dyn Ui, s: &str) -> Result<(), Cancelled> {
    ui.say(s)
}

/// Write `s` as it is and a line end: text that is not pezate's own
/// sentence and must not be broken again (the exact bytes of the facts
/// and the lines of a difference).
fn say_raw(ui: &mut dyn Ui, s: &str) -> Result<(), Cancelled> {
    ui.say_raw(s)
}

/// Start a paragraph: one empty line.
fn blank(ui: &mut dyn Ui) -> Result<(), Cancelled> {
    ui.blank()
}

/// Start a step: its heading, the name in `lang`.
fn heading(ui: &mut dyn Ui, lang: Lang, name: &'static str) -> Result<(), Cancelled> {
    ui.heading(lang, name)
}

/// Print `lines`, after an empty line, and end with `code`.
fn end(ui: &mut dyn Ui, lines: &[&str], code: &'static str) -> Outcome {
    ui.end(lines);
    Outcome::Stop(code)
}

/// Ask until `accept` takes an answer, at most [`TRIES`] refused
/// answers in all: `tries` counts them for this question, and is not
/// reset when the person goes back and comes to it again. A page offers
/// the answers of `menu`; the answer picked there is checked by
/// `accept` like a typed one, and counts like one. `nav` says whether
/// Esc goes back and what the field starts with (only the first time
/// it is shown: a field asked again after a refused answer starts
/// empty, as in line form).
fn ask_checked<T>(
    ui: &mut dyn Ui,
    lang: Lang,
    prompt: &str,
    menu: Option<&Menu>,
    mut nav: Nav<'_>,
    tries: &mut usize,
    mut accept: impl FnMut(&str) -> Result<T, String>,
) -> Moved<T> {
    while *tries < TRIES {
        let Some(line) = ui.ask_nav(prompt, false, menu, nav).map_err(cancelled)? else {
            return Err(Left::Back);
        };
        match accept(&line) {
            Ok(v) => return Ok(v),
            Err(why) => {
                *tries += 1;
                nav.prefill = "";
                say(ui, &why).map_err(cancelled)?;
            }
        }
    }
    Err(end(
        ui,
        &[tr(lang, t::TOO_MANY_TRIES_LINE), tr(lang, t::MANUAL_WAY)],
        stop::TOO_MANY_TRIES,
    )
    .into())
}

/// The label a page shows for a line of a numbered list of the line
/// form (`  3) Another service`): the line without its indent and its
/// number. A line of another form is shown whole.
pub fn menu_label(line: &str) -> &str {
    let body = line.trim_start_matches(' ');
    let rest = body.trim_start_matches(|c: char| c.is_ascii_digit());
    match rest.strip_prefix(") ") {
        Some(label) if rest.len() < body.len() => label,
        _ => body,
    }
}

/// The AI service chosen from the menu. It decides only the prompts, the
/// endpoint set for 1 and 2 and the default model for 2: nothing of it
/// is written to the configuration or sent, which hold the endpoint and
/// the model as before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// 1: OpenAI, at [`OPENAI_ENDPOINT`].
    OpenAi,
    /// 2: Anthropic, at [`ANTHROPIC_ENDPOINT`].
    Anthropic,
    /// 3: another service with an OpenAI-compatible Chat Completions
    /// API; the endpoint is typed.
    Other,
}

impl Service {
    /// The service for an answer to [`t::SERVICE_PROMPT`]: exactly `1`,
    /// `2` or `3`.
    pub fn from_answer(answer: &str) -> Option<Service> {
        match answer {
            "1" => Some(Service::OpenAi),
            "2" => Some(Service::Anthropic),
            "3" => Some(Service::Other),
            _ => None,
        }
    }

    /// The question for the key.
    pub fn key_prompt(self) -> &'static str {
        match self {
            Service::OpenAi => t::KEY_PROMPT_OPENAI,
            Service::Anthropic => t::KEY_PROMPT_ANTHROPIC,
            Service::Other => t::KEY_PROMPT,
        }
    }

    /// The line that says the endpoint set for 1 and 2, in English.
    fn endpoint_set_line(self) -> Option<&'static str> {
        match self {
            Service::OpenAi => Some(t::ENDPOINT_SET_OPENAI_LINE),
            Service::Anthropic => Some(t::ENDPOINT_SET_ANTHROPIC_LINE),
            Service::Other => None,
        }
    }

    /// The endpoint set without asking, and the end of the line that
    /// says so; `None` when the endpoint is typed.
    pub fn fixed_endpoint(self) -> Option<(&'static str, &'static str)> {
        match self {
            Service::OpenAi => Some((OPENAI_ENDPOINT, t::ENDPOINT_SET_OPENAI)),
            Service::Anthropic => Some((ANTHROPIC_ENDPOINT, t::ENDPOINT_SET_ANTHROPIC)),
            Service::Other => None,
        }
    }

    /// The model taken on Enter alone, if any.
    pub fn default_model(self) -> Option<&'static str> {
        match self {
            Service::Anthropic => Some(ANTHROPIC_DEFAULT_MODEL),
            Service::OpenAi | Service::Other => None,
        }
    }

    /// The question for the model.
    pub fn model_prompt(self) -> String {
        self.model_prompt_in(Lang::En)
    }

    /// [`Service::model_prompt`] in `lang`.
    pub fn model_prompt_in(self, lang: Lang) -> String {
        match self.default_model() {
            Some(m) => fill(lang, t::MODEL_DEFAULT_PROMPT, &[("model", m)]),
            None => tr(lang, t::MODEL_PROMPT).to_string(),
        }
    }
}

/// The menu of AI services, then its number. Only `1`, `2` or `3`,
/// typed exactly, is taken; anything else is asked again, and the third
/// refused answer ends the setup (`too_many_tries`). On a page the
/// cursor starts on `before`, the service chosen before when the person
/// came back; with `back`, Esc goes back one page.
fn choose_service(
    ui: &mut dyn Ui,
    lang: Lang,
    before: Option<Service>,
    back: bool,
    tries: &mut usize,
) -> Moved<Service> {
    let c = cancelled;
    heading(ui, lang, t::STEP_SERVICE).map_err(c)?;
    blank(ui).map_err(c)?;
    say(ui, tr(lang, t::SERVICE_HEADER)).map_err(c)?;
    let lines = [t::SERVICE_OPENAI, t::SERVICE_ANTHROPIC, t::SERVICE_OTHER];
    if !ui.full() {
        blank(ui).map_err(c)?;
        for line in lines {
            say(ui, tr(lang, line)).map_err(c)?;
        }
        blank(ui).map_err(c)?;
    }
    // A page offers the same three answers.
    let menu = Menu {
        question: None,
        choices: lines
            .iter()
            .zip(["1", "2", "3"])
            .map(|(line, answer)| MenuChoice {
                answer: answer.to_string(),
                label: menu_label(tr(lang, line)).to_string(),
                detail: Vec::new(),
            })
            .collect(),
        start: match before {
            None | Some(Service::OpenAi) => 0,
            Some(Service::Anthropic) => 1,
            Some(Service::Other) => 2,
        },
        extra: None,
    };
    let nav = Nav { back, prefill: "" };
    ask_checked(
        ui,
        lang,
        tr(lang, t::SERVICE_PROMPT),
        Some(&menu),
        nav,
        tries,
        |answer| Service::from_answer(answer).ok_or_else(|| tr(lang, t::SERVICE_BAD).to_string()),
    )
}

/// An endpoint as the configuration's rule reads it, with its host:
/// the same check for a typed endpoint and for one set from a constant.
fn checked_endpoint(lang: Lang, l: &str) -> Result<(String, String), String> {
    match parse_endpoint(l) {
        Ok(e) => Ok((l.to_string(), e.host)),
        Err(code) => Err(fill(lang, t::ENDPOINT_BAD_CODE, &[("code", code)])),
    }
}

/// The endpoint set for 1 and 2 and its host, checked as a typed one
/// is; `None` for 3, whose endpoint is typed ([`ask_endpoint`]).
fn fixed_endpoint(ui: &mut dyn Ui, lang: Lang, service: Service) -> Step<Option<(String, String)>> {
    let Some((endpoint, _)) = service.fixed_endpoint() else {
        return Ok(None);
    };
    match checked_endpoint(lang, endpoint) {
        Ok(e) => Ok(Some(e)),
        // Never for the constants (a test checks them); refused as a
        // typed one would be.
        Err(why) => Err(end(
            ui,
            &[&why, tr(lang, t::MANUAL_WAY)],
            stop::CHECK_FAILED,
        )),
    }
}

/// The line that says the endpoint set for 1 and 2 (nothing for 3),
/// as a paragraph of its own.
fn say_fixed_endpoint(ui: &mut dyn Ui, lang: Lang, service: Service) -> Result<(), Cancelled> {
    if let (Some((endpoint, _)), Some(set_line)) =
        (service.fixed_endpoint(), service.endpoint_set_line())
    {
        blank(ui)?;
        say(ui, &fill(lang, set_line, &[("endpoint", endpoint)]))?;
    }
    Ok(())
}

/// The endpoint of another service (3), and its host: typed, and it
/// passes [`parse_endpoint`]; it is then written to the configuration
/// as it is. Asked before the key, so that a key is always typed for
/// the endpoint it is sent to. The field starts with `before`, the
/// endpoint typed before when the person came back.
fn ask_endpoint(
    ui: &mut dyn Ui,
    lang: Lang,
    before: &str,
    tries: &mut usize,
) -> Moved<(String, String)> {
    let nav = Nav {
        back: true,
        prefill: before,
    };
    ask_checked(
        ui,
        lang,
        tr(lang, t::ENDPOINT_PROMPT),
        None,
        nav,
        tries,
        |l| checked_endpoint(lang, l),
    )
}

/// The model: Enter alone takes the service's default where it has
/// one; any name, the default included, must pass [`model_name_ok`].
/// The field starts with `before`, the name given before when the
/// person came back.
fn model_for(
    ui: &mut dyn Ui,
    lang: Lang,
    service: Service,
    before: &str,
    tries: &mut usize,
) -> Moved<String> {
    let prompt = service.model_prompt_in(lang);
    let nav = Nav {
        back: true,
        prefill: before,
    };
    ask_checked(ui, lang, &prompt, None, nav, tries, |l| {
        let name = match (l, service.default_model()) {
            ("", Some(d)) => d,
            _ => l,
        };
        if model_name_ok(name) {
            Ok(name.to_string())
        } else {
            Err(tr(lang, t::MODEL_BAD).to_string())
        }
    })
}

/// The key: 1 to [`KEY_MAX`] bytes of printable ASCII without spaces,
/// read with echo off. An empty line ends the setup without the AI,
/// unless a key was received before (`have`: the person came back to
/// this question): then Enter alone keeps that key (`Ok(None)`). A key
/// typed is given back (`Ok(Some)`); the caller wipes the one before
/// as it takes it. No byte of the key is shown: one `*` is shown for
/// each character. Refused keys are counted in `tries` as for the
/// other questions.
fn read_key(
    ui: &mut dyn Ui,
    lang: Lang,
    prompt: &str,
    have: bool,
    tries: &mut usize,
) -> Moved<Option<Secret>> {
    while *tries < TRIES {
        let Some(key) = ui.secret_nav(prompt, KEY_MAX, true).map_err(cancelled)? else {
            return Err(Left::Back);
        };
        if key.is_empty() {
            if have {
                return Ok(None);
            }
            return Err(end(
                ui,
                &[tr(lang, t::NO_KEY_LINE), tr(lang, t::MANUAL_WAY)],
                stop::NO_KEY,
            )
            .into());
        }
        if key.len() <= KEY_MAX && key.as_ref().iter().all(|b| (0x21..=0x7e).contains(b)) {
            return Ok(Some(key));
        }
        drop(key);
        *tries += 1;
        say(ui, tr(lang, t::KEY_BAD)).map_err(cancelled)?;
    }
    Err(end(
        ui,
        &[tr(lang, t::TOO_MANY_TRIES_LINE), tr(lang, t::MANUAL_WAY)],
        stop::TOO_MANY_TRIES,
    )
    .into())
}

/// The key's page after the AI service refused the key (HTTP `status`):
/// the field starts empty, the reason is on its `! ` line, and Enter
/// alone stays on the page (it neither stops nor goes on: no key is
/// kept); Ctrl-C stops and Esc goes back one page. A key that is not
/// of the form is refused and counted as on the first visit.
fn read_key_again(ui: &mut dyn Ui, lang: Lang, status: &str, tries: &mut usize) -> Moved<Secret> {
    let prompt = tr(lang, t::KEY_AGAIN_PROMPT);
    let mut note = Some(fill(lang, t::KEY_REFUSED_LINE, &[("status", status)]));
    while *tries < TRIES {
        let typed = ui
            .secret_noted(prompt, KEY_MAX, true, note.as_deref())
            .map_err(cancelled)?;
        let Some(key) = typed else {
            return Err(Left::Back);
        };
        if key.is_empty() {
            note = Some(tr(lang, t::KEY_AGAIN_EMPTY).to_string());
            continue;
        }
        if key.len() <= KEY_MAX && key.as_ref().iter().all(|b| (0x21..=0x7e).contains(b)) {
            return Ok(key);
        }
        drop(key);
        *tries += 1;
        note = None;
        say(ui, tr(lang, t::KEY_BAD)).map_err(cancelled)?;
    }
    Err(end(
        ui,
        &[tr(lang, t::TOO_MANY_TRIES_LINE), tr(lang, t::MANUAL_WAY)],
        stop::TOO_MANY_TRIES,
    )
    .into())
}

/// What the consent screen says: where the facts go and what is sent.
fn consent_text(
    ui: &mut dyn Ui,
    lang: Lang,
    endpoint: &str,
    host: &str,
    model: &str,
    facts: &Facts,
) -> Result<(), Cancelled> {
    say(ui, tr(lang, t::CONSENT_HEADER))?;
    blank(ui)?;
    let endpoint = pezate_render::ident(endpoint);
    let host = pezate_render::ident(host);
    let model = pezate_render::ident(model);
    let shown = [
        (t::CONSENT_ENDPOINT_LINE, "endpoint", &endpoint),
        (t::CONSENT_HOST_LINE, "host", &host),
        (t::CONSENT_MODEL_LINE, "model", &model),
    ];
    for (template, name, value) in shown {
        say(ui, &fill(lang, template, &[(name, value)]))?;
    }
    blank(ui)?;
    say(ui, tr(lang, t::CONSENT_FACTS_HEADER))?;
    blank(ui)?;
    for (key, label, value) in &facts.lines {
        let label = tr(lang, label);
        say(ui, &format!("  {label} [{key}]: {value}"))?;
    }
    for line in [
        t::CONSENT_ALSO_SENT,
        t::CONSENT_SYSTEM_PROMPT,
        t::CONSENT_TERMS,
    ] {
        blank(ui)?;
        say(ui, tr(lang, line))?;
    }
    blank(ui)
}

/// What a page offers at the consent question, under a question of
/// its own (the line form's `[Y/n/v]` and how to type are not shown):
/// "Do not send" (the answer `n`) first, where the cursor starts, with
/// what it does under it; then "Send" (`y`), with the line that there
/// is no way back after it; and the key `v` for the exact bytes. Enter alone does not send on a page. (In line form
/// Enter alone sends, as before.)
pub fn consent_menu(lang: Lang) -> Menu {
    consent_menu_for(lang, AfterSend::NoBack)
}

/// Whether the page of the changes will go back after Send: what the
/// line under "Send" on the consent page says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AfterSend {
    /// No way back, in line form or with no launcher to ask
    /// ([`t::CONSENT_NO_BACK`]).
    NoBack,
    /// The launcher can still start a new AI part
    /// ([`AiLink::can_renew`]): going back stays possible and drops
    /// the AI's answer ([`t::CONSENT_BACK_AGAIN`]).
    BackAgain,
    /// The facts were sent again [`crate::AI_RENEW_MAX`] times, the
    /// most one setup allows (after going back or a refused key): no
    /// way back this time
    /// ([`t::CONSENT_NO_BACK_USED`]).
    BackUsed,
}

/// [`consent_menu`], with the line under "Send" that `after` says.
pub fn consent_menu_for(lang: Lang, after: AfterSend) -> Menu {
    let after_send = match after {
        AfterSend::NoBack => t::CONSENT_NO_BACK,
        AfterSend::BackAgain => t::CONSENT_BACK_AGAIN,
        AfterSend::BackUsed => t::CONSENT_NO_BACK_USED,
    };
    Menu {
        question: Some(tr(lang, t::CONSENT_QUESTION).to_string()),
        choices: vec![
            MenuChoice {
                answer: "n".to_string(),
                label: tr(lang, t::CONSENT_DO_NOT_SEND).to_string(),
                detail: vec![tr(lang, t::CONSENT_STOPS).to_string()],
            },
            MenuChoice {
                answer: "y".to_string(),
                label: tr(lang, t::CONSENT_SEND).to_string(),
                detail: vec![tr(lang, after_send).to_string()],
            },
        ],
        start: 0,
        extra: Some(MenuKey {
            key: 'v',
            answer: "v".to_string(),
            hint: tr(lang, t::CONSENT_BYTES).to_string(),
        }),
    }
}

/// What the consent screen shows besides the facts.
struct Shown<'a> {
    endpoint: &'a str,
    host: &'a str,
    model: &'a str,
    /// The person came back from the page of the changes: say first
    /// that the AI's answer was dropped ([`t::ANSWER_DROPPED_LINE`]).
    dropped: bool,
    /// A key was typed again after the AI service refused the one
    /// before: say first that the facts were sent once and that Send
    /// sends them again ([`t::CONSENT_AFTER_REFUSED`]).
    refused: bool,
    /// What the line under Send says ([`consent_menu_for`]).
    after: AfterSend,
}

/// The consent screen. `Ok(())` only when the answer was Enter alone
/// or `y` ([`yes_no`]): typed in line form, or picked on a page from
/// [`consent_menu`]. Nothing of an answer here is kept: each time the
/// page is shown it starts on "Do not send", with the values as they
/// are now. On a page Esc goes back one page.
///
/// Typed-ahead input is dropped before each time it is asked, so a
/// stray Enter typed while waiting cannot answer it, and also what is
/// typed in the first [`QUIET_BEFORE_READ`] after it is shown. The end
/// of input, an error, the deadline and a terminal that is not one
/// stop: they never count as yes.
fn consent(
    ui: &mut dyn Ui,
    lang: Lang,
    shown: &Shown<'_>,
    facts: &Facts,
    exact: &[u8],
) -> Moved<()> {
    let c = cancelled;
    heading(ui, lang, t::STEP_CONSENT).map_err(c)?;
    blank(ui).map_err(c)?;
    if shown.refused {
        say(ui, tr(lang, t::CONSENT_AFTER_REFUSED)).map_err(c)?;
        blank(ui).map_err(c)?;
    } else if shown.dropped {
        say(ui, tr(lang, t::ANSWER_DROPPED_LINE)).map_err(c)?;
        blank(ui).map_err(c)?;
    }
    consent_text(ui, lang, shown.endpoint, shown.host, shown.model, facts).map_err(c)?;
    let menu = consent_menu_for(lang, shown.after);
    let nav = Nav {
        back: true,
        prefill: "",
    };
    loop {
        if !ui.is_terminal() {
            return Err(c(Cancelled).into());
        }
        let prompt = tr(lang, t::CONSENT_PROMPT);
        let Some(answer) = ui.ask_nav(prompt, true, Some(&menu), nav).map_err(c)? else {
            return Err(Left::Back);
        };
        match (yes_no(&answer), answer.as_str()) {
            (Some(true), _) => return Ok(()),
            (None, "v") => {
                say(ui, tr(lang, t::EXACT_BYTES_HEADER)).map_err(c)?;
                // Checked printable ASCII without a backslash, so ident
                // shows every byte as it is: what is shown is what is
                // sent. One line, never wrapped by pezate.
                let bytes = pezate_render::ident(&String::from_utf8_lossy(exact));
                say_raw(ui, &bytes).map_err(c)?;
                say(ui, tr(lang, t::EXACT_BYTES_END)).map_err(c)?;
                blank(ui).map_err(c)?;
            }
            (Some(false), _) => {
                return Err(end(
                    ui,
                    &[tr(lang, t::NOT_SENT_LINE), tr(lang, t::MANUAL_WAY)],
                    stop::DECLINED,
                )
                .into())
            }
            (None, _) => {}
        }
    }
}

/// The width the AI's text is wrapped to when the terminal does not tell
/// its own, and the narrowest and widest it is wrapped to: the shared
/// rules of [`pezate_render::ai`], which `pezate show` uses too.
pub use pezate_render::ai::{FRAME_WIDTH_DEFAULT, FRAME_WIDTH_RANGE};

/// Text written by the AI model, as it is shown: every line starts with
/// [`t::AI_LINE_PREFIX`], wrapped to `width` columns. No line end
/// follows the last line.
///
/// The strict reader already refused every control, escape, invisible
/// and direction character in it; [`pezate_render::ai::ai_lines_text`]
/// escapes any that would still reach here, makes every run of white
/// space one space and breaks the text itself, before the terminal
/// would, so that every visual line of it starts with the prefix: a fake
/// `Change k of n` or a fake question written by the AI still starts
/// with `AI> `, which no line of pezate's own does. `pezate show` shows
/// the planner's explanation with the same function.
pub fn ai_lines_text(text: &str, width: usize) -> String {
    pezate_render::ai::ai_lines_text(text, width)
}

fn ai_lines(ui: &mut dyn Ui, text: &str) -> Result<(), Cancelled> {
    ui.ai(text)
}

/// pezate's heading for change `k` (from 1) of `n`:
/// `Change k of n: [MARK] <key>`, or without the mark.
pub fn change_heading(k: usize, n: usize, a: &Applied) -> String {
    change_heading_in(Lang::En, k, n, a)
}

/// [`change_heading`] in `lang`: the words are translated, the mark and
/// the key are not.
pub fn change_heading_in(lang: Lang, k: usize, n: usize, a: &Applied) -> String {
    let (k, n) = (k.to_string(), n.to_string());
    let mut line = fill(lang, t::CHANGE_HEADING, &[("k", &k), ("n", &n)]);
    line.push_str(": ");
    if let Some(m) = a.mark {
        line.push_str(m.label());
        line.push(' ');
    }
    line.push_str(a.field.as_str());
    line
}

/// A value as shown on the screen: names through `pezate_render::ident`.
fn shown_value(v: &Value) -> String {
    match v {
        Value::Name(n) => pezate_render::ident(n),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
    }
}

/// What a field holds in `cfg`: the entries of a list, or one value.
enum Held {
    List(Vec<String>),
    One(String),
}

fn names_of(v: &[String]) -> Held {
    Held::List(v.iter().map(|n| pezate_render::ident(n)).collect())
}

fn held(cfg: &Config, field: Field) -> Held {
    let a = &cfg.allow;
    let h = &cfg.healthcheck;
    match field {
        Field::AllowPackages => names_of(&a.packages),
        Field::AllowUnits => names_of(&a.units),
        Field::AllowSshdOptions => names_of(&a.sshd_options),
        Field::AllowSysctlKeys => names_of(&a.sysctl_keys),
        Field::AllowModulesBlock => names_of(&a.modules_block),
        Field::HealthcheckIgnoreUnits => names_of(&h.ignore_units),
        Field::HealthcheckIgnorePorts => {
            Held::List(h.ignore_ports.iter().map(u16::to_string).collect())
        }
        Field::HealthcheckProfiles => Held::List(
            h.profiles
                .iter()
                .map(|p| pezate_render::ident(&p.name))
                .collect(),
        ),
        Field::HealthcheckNetProfiles => Held::List(
            h.profiles
                .iter()
                .filter(|p| p.net)
                .map(|p| pezate_render::ident(&p.name))
                .collect(),
        ),
        Field::AllowPackagesAllSecurity => Held::One(a.packages_all_security.to_string()),
        Field::LevelBEnabled => Held::One(cfg.level_b.enabled.to_string()),
        Field::ApprovalSecondSigner => Held::One(
            match cfg.approval.second_signer {
                pezate_config::SecondSigner::Same => "same",
                pezate_config::SecondSigner::Other => "other",
            }
            .to_string(),
        ),
        Field::RollbackMode => Held::One(
            match cfg.rollback.mode {
                pezate_config::RollbackMode::Auto => "auto",
                pezate_config::RollbackMode::Manual => "manual",
            }
            .to_string(),
        ),
        Field::SnapshotConfig => Held::One(pezate_render::ident(&cfg.snapshot.config)),
        Field::SnapshotRetainDays => Held::One(cfg.snapshot.retain_days.to_string()),
        Field::HealthcheckSettle => Held::One(h.settle.to_string()),
        Field::HealthcheckSecondCheckAfter => Held::One(h.second_check_after.to_string()),
    }
}

fn shown_list(lang: Lang, l: &[String]) -> String {
    if l.is_empty() {
        tr(lang, t::EMPTY_LIST).to_string()
    } else {
        l.join(", ")
    }
}

/// The field's value in `base` and with change `a` alone, as shown on
/// the lines `now:` and `proposed:`. Both are pezate's own reading of
/// the configuration and the change's value, never the AI's words. A
/// list keeps the order the merge gives it: an added entry goes last,
/// except in the sorted lists `healthcheck.ignore_units` and
/// `healthcheck.ignore_ports`.
pub fn now_and_proposed(base: &Config, a: &Applied) -> (String, String) {
    now_and_proposed_in(Lang::En, base, a)
}

/// [`now_and_proposed`] in `lang` (only the word for an empty list
/// changes).
pub fn now_and_proposed_in(lang: Lang, base: &Config, a: &Applied) -> (String, String) {
    match held(base, a.field) {
        Held::One(now) => (now, shown_value(&a.value)),
        Held::List(now) => {
            let v = shown_value(&a.value);
            let mut after = now.clone();
            match a.op {
                Op::Remove => after.retain(|x| *x != v),
                _ => {
                    if !after.contains(&v) {
                        after.push(v);
                    }
                    match a.field {
                        Field::HealthcheckIgnoreUnits => after.sort(),
                        Field::HealthcheckIgnorePorts => {
                            after.sort_by_key(|p| p.parse::<u32>().unwrap_or(u32::MAX));
                        }
                        _ => {}
                    }
                }
            }
            (shown_list(lang, &now), shown_list(lang, &after))
        }
    }
}

/// The lines `now:` and `proposed:` before `now` and `proposed`: two
/// spaces, the label and a colon, then spaces so that both values start
/// in the same column (counted with `pezate_i18n::width`), then one space.
/// In English, [`t::CHANGE_NOW`] and [`t::CHANGE_PROPOSED`].
pub fn now_proposed_labels(lang: Lang) -> (String, String) {
    let now = tr(lang, t::NOW_LABEL);
    let proposed = tr(lang, t::PROPOSED_LABEL);
    let w = pezate_i18n::width(now).max(pezate_i18n::width(proposed));
    let label = |l: &str| format!("  {l}:{} ", " ".repeat(w - pezate_i18n::width(l)));
    (label(now), label(proposed))
}

/// The AI's changes that make a difference, as the items the person
/// takes or leaves. A change without a mark is included unless `n` (or
/// `N`, `no`) is typed; a marked one is asked the same way. Each item
/// is pezate's heading and its values, then the AI's reason (every
/// line starting with [`t::AI_LINE_PREFIX`]), then pezate's question,
/// so the question always comes after the AI's last line. `n` is the
/// number of changes in the headings: these and pezate's own, if any
/// ([`own_all_security`]).
fn change_items(
    lang: Lang,
    base: &Config,
    changes: &[Change],
    applied: &[Applied],
    n: usize,
) -> Vec<ChangeItem> {
    let (now_label, proposed_label) = now_proposed_labels(lang);
    applied
        .iter()
        .enumerate()
        .map(|(k, a)| {
            let (now, proposed) = now_and_proposed_in(lang, base, a);
            let all_security =
                a.field == Field::AllowPackagesAllSecurity && a.value == Value::Bool(true);
            ChangeItem {
                heading: change_heading_in(lang, k + 1, n, a),
                now: format!("{now_label}{now}"),
                proposed: format!("{proposed_label}{proposed}"),
                note: all_security
                    .then(|| format!("    {}", tr(lang, pezate_config_diff::NOTE_ALL_SECURITY))),
                reason: match changes.get(a.index) {
                    Some(c) => Reason::Ai(c.reason.clone()),
                    None => Reason::None,
                },
                prompt: tr(lang, t::SELECT_PROMPT),
            }
        })
        .collect()
}

/// The reason of pezate's own change. A change needs one to pass the
/// merge's checks; it is never shown ([`t::ALL_SECURITY_OWN`] is).
const OWN_REASON: &str = "Added by pezate.";

/// pezate's own change, added to every proposal: set
/// `allow.packages_all_security` to `true`, so that pezate plans and
/// applies the security updates of every package, not only of those the
/// AI named in `allow.packages` (with automatic approval set up, they
/// may be approved automatically too). `None` when `base` holds `true` already, when a
/// change of the AI that makes a difference (`applied`) sets the same
/// key (it is asked there, once), or when the AI's changes leave no
/// room for one more ([`MAX_CHANGES`]).
///
/// The change goes through the same merge as the AI's, so it gets its
/// mark (`[WIDEN]`) from the values like any other, and the root screen
/// shows and asks it again like any marked line.
pub fn own_all_security(
    base: &Config,
    applied: &[Applied],
    inventory: &Inventory,
) -> Option<(Change, Applied)> {
    let field = Field::AllowPackagesAllSecurity;
    if base.allow.packages_all_security
        || applied.iter().any(|a| a.field == field)
        || applied.len() >= MAX_CHANGES
    {
        return None;
    }
    let change = Change {
        field,
        op: Op::Set,
        value: Value::Bool(true),
        reason: OWN_REASON.to_string(),
    };
    let merged =
        pezate_setup_proposal::apply(base, std::slice::from_ref(&change), inventory, FORMAT)
            .ok()?;
    let applied = merged.applied.into_iter().next()?;
    Some((change, applied))
}

/// pezate's own change `a` ([`own_all_security`]), asked as the last
/// change (`n` of `n`): pezate's heading and values as for any change,
/// the diff's note, then pezate's own lines in the place of the AI's
/// reason (none starts with [`t::AI_LINE_PREFIX`]) and its own
/// question. Enter alone or `y` includes it, `n`, `N` or `no` leaves it
/// out, as for the other changes.
fn all_security_item(lang: Lang, base: &Config, a: &Applied, n: usize) -> ChangeItem {
    let (now_label, proposed_label) = now_proposed_labels(lang);
    let (now, proposed) = now_and_proposed_in(lang, base, a);
    ChangeItem {
        heading: change_heading_in(lang, n, n, a),
        now: format!("{now_label}{now}"),
        proposed: format!("{proposed_label}{proposed}"),
        note: Some(format!(
            "    {}",
            tr(lang, pezate_config_diff::NOTE_ALL_SECURITY)
        )),
        reason: Reason::Own(vec![
            tr(lang, t::ALL_SECURITY_OWN).to_string(),
            tr(lang, t::ALL_SECURITY_WHAT).to_string(),
        ]),
        prompt: tr(lang, t::ALL_SECURITY_PROMPT),
    }
}

/// The configuration key of the protection level, the one key the
/// person chooses in this dialogue apart from the `[ai]` table.
pub const LEVEL_KEY: &str = "host.protection_level";

/// The line for `level` among the choices: its public name, what it is
/// and whether pezate applies changes at it, in the words of the root
/// screen's note of the level.
pub fn level_line(level: ProtectionLevel) -> String {
    level_line_in(Lang::En, level)
}

/// [`level_line`] in `lang`; the public name is not translated.
pub fn level_line_in(lang: Lang, level: ProtectionLevel) -> String {
    let what = tr(
        lang,
        match level {
            ProtectionLevel::Pl0 => t::LEVEL_PL0_WHAT,
            ProtectionLevel::Pl1 => t::LEVEL_PL1_WHAT,
            ProtectionLevel::Pl2 => t::LEVEL_PL2_WHAT,
            ProtectionLevel::Pl3 => t::LEVEL_PL3_WHAT,
        },
    );
    let applies = tr(
        lang,
        if level.in_preview() {
            t::LEVEL_APPLIES
        } else {
            t::LEVEL_DOES_NOT_APPLY
        },
    );
    // The two sentences are joined as the language writes them: no
    // space after a full-width full stop (Chinese, Japanese).
    let space = if what.chars().last().is_some_and(wide) {
        ""
    } else {
        " "
    };
    format!("{}: {what}{space}{applies}", level.public_name())
}

/// Whether `c` is drawn two columns wide ([`pezate_i18n::width`]).
fn wide(c: char) -> bool {
    pezate_i18n::width(c.encode_utf8(&mut [0; 4])) == 2
}

/// What `level` is and whether pezate applies changes at it, in `lang`:
/// [`level_line_in`] without the public name, shown under the name
/// among the choices.
pub fn level_description_in(lang: Lang, level: ProtectionLevel) -> String {
    let line = level_line_in(lang, level);
    let name = format!("{}: ", level.public_name());
    line.strip_prefix(&name).unwrap_or(&line).to_string()
}

/// The protection level, after the model and before the consent.
///
/// A level the current file declares is kept: one line says so and
/// nothing is asked (`Ok(None)`). Otherwise the choices are the levels
/// `level_offer` gives for the facts, numbered from 1 in its order
/// (lowest first), each with its one-line description; only one of
/// those numbers, typed exactly, is taken. There is no default: Enter
/// alone, another number or anything else is asked again, and the
/// third refused answer ends the setup (`too_many_tries`). The level
/// is the person's: it is not part of what is sent to the AI part, and
/// the AI's proposal cannot name it. On a page the cursor starts on
/// `before`, the level chosen before when the person came back (the
/// first level otherwise), and Esc goes back one page.
fn protection_level(
    ui: &mut dyn Ui,
    lang: Lang,
    declared: Declaration,
    facts: LevelFacts,
    before: Option<ProtectionLevel>,
    tries: &mut usize,
) -> Moved<Option<ProtectionLevel>> {
    let c = cancelled;
    match declared {
        Declaration::Declared(l) => {
            heading(ui, lang, t::STEP_LEVEL).map_err(c)?;
            blank(ui).map_err(c)?;
            let line = fill(lang, t::LEVEL_KEPT, &[("level", l.public_name())]);
            say(ui, &line).map_err(c)?;
            return Ok(None);
        }
        Declaration::Invalid => {
            return Err(end(
                ui,
                &[tr(lang, t::LEVEL_INVALID_LINE)],
                stop::PROTECTION_LEVEL_INVALID,
            )
            .into());
        }
        Declaration::NotDeclared => {}
    }
    let offer = level_offer(facts);
    let levels = offer.levels();
    heading(ui, lang, t::STEP_LEVEL).map_err(c)?;
    blank(ui).map_err(c)?;
    say(ui, tr(lang, t::LEVEL_HEADER)).map_err(c)?;
    blank(ui).map_err(c)?;
    say(ui, tr(lang, t::LEVEL_NOT_AI)).map_err(c)?;
    // Each choice: its number and name, then what it is under it, with
    // an empty line between the choices. A page offers the same
    // choices.
    let mut menu = Menu {
        start: before
            .and_then(|b| levels.iter().position(|l| *l == b))
            .unwrap_or(0),
        ..Menu::default()
    };
    for (i, l) in levels.iter().enumerate() {
        let mut detail = vec![level_description_in(lang, *l)];
        if *l == ProtectionLevel::Pl0 && offer.withheld() == Some(Withheld::NotBtrfs) {
            detail.push(tr(lang, t::LEVEL_NOT_BTRFS).to_string());
        }
        if !ui.full() {
            blank(ui).map_err(c)?;
            say(ui, &format!("  {}) {}", i + 1, l.public_name())).map_err(c)?;
            for d in &detail {
                say(ui, &format!("     {d}")).map_err(c)?;
            }
        }
        menu.choices.push(MenuChoice {
            answer: (i + 1).to_string(),
            label: l.public_name().to_string(),
            detail,
        });
    }
    if offer.withheld() == Some(Withheld::NoSnapper) {
        blank(ui).map_err(c)?;
        say(ui, tr(lang, t::LEVEL_NO_SNAPPER)).map_err(c)?;
    }
    blank(ui).map_err(c)?;
    let prompt = tr(
        lang,
        if levels.len() == 4 {
            t::LEVEL_PROMPT_4
        } else {
            t::LEVEL_PROMPT_3
        },
    );
    let nav = Nav {
        back: true,
        prefill: "",
    };
    let level = ask_checked(ui, lang, prompt, Some(&menu), nav, tries, |answer| {
        levels
            .iter()
            .enumerate()
            .find(|(i, _)| answer == (i + 1).to_string())
            .map(|(_, l)| *l)
            .ok_or_else(|| tr(lang, t::LEVEL_BAD).to_string())
    })?;
    Ok(Some(level))
}

/// How many lines of `d` the root screen asks one at a time, counted as
/// the root writer counts them against [`MAX_MARKED_LINES`]: every
/// marked line, and the protection level's line whatever its mark (a
/// level such as Protect-2 lowers nothing but is still asked).
pub fn asked_count(d: &Diff) -> usize {
    d.changes
        .iter()
        .filter(|c| c.mark.is_some() || c.key == LEVEL_KEY)
        .count()
}

/// The `ALNG` payload: the tag, or `other`, a space and the name.
pub fn language_payload(language: Language, name: Option<&str>) -> String {
    match (language, name) {
        (Language::Other, Some(n)) => format!("other {n}"),
        (l, _) => l.tag().to_string(),
    }
}

/// The pages before anything is sent, in order. Which page comes
/// after which depends on the answers: the name of the language only
/// for `other`; the endpoint only for another service (3), and there
/// before the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    LanguageName,
    Service,
    Endpoint,
    Key,
    Model,
    Level,
    Consent,
}

impl Page {
    /// Where each page counts its refused answers.
    fn index(self) -> usize {
        self as usize
    }
}

/// The answers so far, kept while the person goes back and forth.
#[derive(Default)]
struct Given {
    language_name: Option<String>,
    service: Option<Service>,
    /// The endpoint and its host: set with the service for 1 and 2,
    /// typed for 3.
    endpoint: Option<(String, String)>,
    /// The key, typed for `endpoint`. Wiped when it is dropped: when
    /// the service or the endpoint changes, and when a new key is
    /// typed in its place.
    key: Option<Secret>,
    /// The key was wiped because the endpoint changed: say so above the
    /// key's field.
    key_erased: bool,
    model: Option<String>,
    level: Option<ProtectionLevel>,
    /// The person went back from the page of the changes: the AI's
    /// answer was dropped. Said once on the consent page.
    answer_dropped: bool,
    /// The AI service refused the key (the HTTP status): the key's page
    /// asks for it again ([`read_key_again`]) until one is typed.
    key_refused: Option<String>,
    /// A key was typed again after a refusal: said once on the consent
    /// page ([`t::CONSENT_AFTER_REFUSED`]).
    refused_sent: bool,
}

/// What [`ask_before_sending`] starts with: the answers so far and the
/// refused answers counted per page, kept over every round of sending.
struct Asked {
    given: Given,
    tries: [usize; 7],
}

/// What is sent to the AI part: the answers of [`Given`] that
/// [`ask_before_sending`] checked are there.
struct ToSend<'a> {
    endpoint: &'a str,
    key: &'a Secret,
    model: &'a str,
}

impl Given {
    /// Forget that the AI service refused the key: the service or the
    /// endpoint changed, and nothing was sent to the new one yet, so its
    /// key's page and its consent page are the first-time ones.
    fn forget_refusal(&mut self) {
        self.key_refused = None;
        self.refused_sent = false;
    }

    fn to_send(&self) -> Option<ToSend<'_>> {
        match (&self.endpoint, &self.key, &self.model) {
            (Some((endpoint, _)), Some(key), Some(model)) => Some(ToSend {
                endpoint,
                key,
                model,
            }),
            _ => None,
        }
    }
}

/// Ask the questions before anything is sent to the AI part, up to and
/// including the consent.
///
/// On the pages, Esc goes back one page from every page but the first
/// (the first is the language's name for `other`, or the AI service).
/// Going back keeps the answers given and shows them again where the
/// page gets its answer: the choice the cursor starts on, the text a
/// field starts with, and for the key a line that says a key was
/// received and that Enter alone keeps it. Every page after it is then
/// asked again from the values as they are now; nothing answered on a
/// later page is taken without being asked again, and the consent page
/// starts on "Do not send" each time. When an answer changes, the ones
/// that depend on it are dropped: another AI service drops its key,
/// endpoint and model (the key is wiped); another endpoint, by even one
/// character, wipes the key, says so above the key's field, and asks
/// it again (going back to the endpoint before does not bring it back).
/// A key typed in the place of one received before wipes the one
/// before as it is taken, so the front holds one copy. Refused answers
/// are counted per question over all its visits.
///
/// `asked` holds the answers from the round before: after the person
/// went back from the page of the changes (the facts were sent), the
/// dialogue comes here again at the consent page (`at`), with every
/// answer as it was, and asks every page from there on again. `after`
/// says whether the consent page offers a way back after Send (the
/// line under it).
#[allow(clippy::too_many_arguments)]
fn ask_before_sending(
    start: &Start,
    ui: &mut dyn Ui,
    lang: Lang,
    declared: Declaration,
    facts: &Facts,
    exact: &[u8],
    asked: &mut Asked,
    resume: Option<Page>,
    after: AfterSend,
) -> Moved<()> {
    let c = cancelled;
    let first = if start.language == Language::Other {
        Page::LanguageName
    } else {
        Page::Service
    };
    let Asked { given: g, tries } = asked;
    let mut at = resume.unwrap_or(first);
    // The page was reached by going back: it says again what the page
    // before it said (its step's heading), since what was said and not
    // shown was dropped.
    let mut came_back = resume.is_some();
    loop {
        let tried = &mut tries[at.index()];
        let next = match at {
            Page::LanguageName => {
                heading(ui, lang, t::STEP_LANGUAGE).map_err(c)?;
                blank(ui).map_err(c)?;
                let nav = Nav {
                    back: false,
                    prefill: g.language_name.as_deref().unwrap_or(""),
                };
                let prompt = tr(lang, t::LANGUAGE_NAME_PROMPT);
                ask_checked(ui, lang, prompt, None, nav, tried, |l| {
                    // ASCII only in this version: the name is written
                    // to pezate.toml and shown on the root screen.
                    if l.is_ascii() && language_name_ok(l) {
                        Ok(l.to_string())
                    } else {
                        Err(tr(lang, t::LANGUAGE_NAME_BAD).to_string())
                    }
                })
                .map(|name| {
                    g.language_name = Some(name);
                    Page::Service
                })
            }
            Page::Service => {
                choose_service(ui, lang, g.service, first != Page::Service, tried).and_then(|s| {
                    if g.service != Some(s) {
                        // Another service: nothing typed for the one
                        // before is kept (the key is wiped as it is
                        // dropped), so its key is never sent to another.
                        g.key = None;
                        g.key_erased = false;
                        g.endpoint = None;
                        g.model = None;
                        // Nothing was sent to it yet: its pages are the
                        // first ones, without a word of a refusal.
                        g.forget_refusal();
                    }
                    g.service = Some(s);
                    if let Some(e) = fixed_endpoint(ui, lang, s)? {
                        g.endpoint = Some(e);
                    }
                    // Each question is a paragraph of its own.
                    blank(ui).map_err(c)?;
                    Ok(if s == Service::Other {
                        Page::Endpoint
                    } else {
                        Page::Key
                    })
                })
            }
            Page::Endpoint => {
                if came_back {
                    heading(ui, lang, t::STEP_SERVICE).map_err(c)?;
                    blank(ui).map_err(c)?;
                }
                let before = g.endpoint.as_ref().map_or("", |(e, _)| e.as_str());
                ask_endpoint(ui, lang, before, tried).and_then(|(e, h)| {
                    let same = g.endpoint.as_ref().is_some_and(|(b, _)| *b == e);
                    if !same && g.key.is_some() {
                        // The key was typed for the endpoint before.
                        g.key = None;
                        g.key_erased = true;
                    }
                    if !same {
                        // Another endpoint: nothing was sent to it yet.
                        g.forget_refusal();
                    }
                    g.endpoint = Some((e, h));
                    blank(ui).map_err(c)?;
                    Ok(Page::Key)
                })
            }
            Page::Key => {
                let service = g.service.unwrap_or(Service::Other);
                if came_back {
                    heading(ui, lang, t::STEP_SERVICE).map_err(c)?;
                    blank(ui).map_err(c)?;
                }
                if let Some(status) = g.key_refused.clone() {
                    // No line that Enter keeps a key: the refused one
                    // was wiped, and Enter alone stays on the page.
                    read_key_again(ui, lang, &status, tried).and_then(|k| {
                        drop(g.key.take());
                        g.key = Some(k);
                        g.key_refused = None;
                        g.refused_sent = true;
                        say_fixed_endpoint(ui, lang, service).map_err(c)?;
                        blank(ui).map_err(c)?;
                        Ok(Page::Model)
                    })
                } else {
                    if g.key_erased {
                        say(ui, tr(lang, t::KEY_ERASED_LINE)).map_err(c)?;
                        blank(ui).map_err(c)?;
                    } else if g.key.is_some() {
                        say(ui, tr(lang, t::KEY_KEPT_LINE)).map_err(c)?;
                        blank(ui).map_err(c)?;
                    }
                    let prompt = tr(lang, service.key_prompt());
                    read_key(ui, lang, prompt, g.key.is_some(), tried).and_then(|typed| {
                        if let Some(k) = typed {
                            // The key before is wiped first: one copy.
                            drop(g.key.take());
                            g.key = Some(k);
                            g.key_erased = false;
                        }
                        say_fixed_endpoint(ui, lang, service).map_err(c)?;
                        blank(ui).map_err(c)?;
                        Ok(Page::Model)
                    })
                }
            }
            Page::Model => {
                let service = g.service.unwrap_or(Service::Other);
                if came_back {
                    heading(ui, lang, t::STEP_SERVICE).map_err(c)?;
                    say_fixed_endpoint(ui, lang, service).map_err(c)?;
                    blank(ui).map_err(c)?;
                }
                let before = g.model.as_deref().unwrap_or("");
                model_for(ui, lang, service, before, tried).and_then(|m| {
                    g.model = Some(m);
                    blank(ui).map_err(c)?;
                    say(ui, tr(lang, t::CHANGE_LATER_LINE)).map_err(c)?;
                    Ok(Page::Level)
                })
            }
            Page::Level => {
                protection_level(ui, lang, declared, facts.level, g.level, tried).map(|l| {
                    g.level = l;
                    Page::Consent
                })
            }
            Page::Consent => {
                let (Some((endpoint, host)), Some(model)) = (&g.endpoint, &g.model) else {
                    return Err(c(Cancelled).into());
                };
                let dropped = std::mem::take(&mut g.answer_dropped);
                let refused = std::mem::take(&mut g.refused_sent);
                let shown = Shown {
                    endpoint,
                    host,
                    model,
                    dropped,
                    refused,
                    after,
                };
                match consent(ui, lang, &shown, facts, exact) {
                    Ok(()) => break,
                    Err(e) => Err(e),
                }
            }
        };
        match next {
            Ok(page) => {
                at = page;
                came_back = false;
            }
            Err(Left::Back) => {
                let service = g.service.unwrap_or(Service::Other);
                at = match at {
                    Page::Consent if matches!(declared, Declaration::Declared(_)) => Page::Model,
                    Page::Consent => Page::Level,
                    Page::Level => Page::Model,
                    Page::Model => Page::Key,
                    Page::Key if service == Service::Other => Page::Endpoint,
                    Page::Key | Page::Endpoint => Page::Service,
                    Page::Service | Page::LanguageName => first,
                };
                came_back = true;
            }
            Err(out) => return Err(out),
        }
    }
    if g.to_send().is_none() {
        return Err(c(Cancelled).into());
    }
    Ok(())
}

/// On pages: until the AI part's next frame begins, show about once a
/// second how long the wait has been and take the keys that stop
/// ([`Ui::waiting`]). The line form waits in [`AiLink::receive`] as
/// before.
fn wait_for_answer(ui: &mut dyn Ui, ai: &mut dyn AiLink, lang: Lang) -> Result<(), Cancelled> {
    if !ui.full() {
        return Ok(());
    }
    let left_at_start = ai.time_left();
    ui.waiting(lang, std::time::Duration::ZERO)?;
    while !ai.answer_within(std::time::Duration::from_secs(1)) {
        ui.waiting(lang, left_at_start.saturating_sub(ai.time_left()))?;
    }
    Ok(())
}

/// Run the dialogue in lines on `term`.
pub fn run(start: &Start, term: &mut dyn Term, ai: &mut dyn AiLink) -> Outcome {
    run_on(start, &mut LineUi::new(term), ai)
}

/// Run the dialogue on `ui`: the same steps, questions and checks in
/// lines and on full-screen pages.
pub fn run_on(start: &Start, ui: &mut dyn Ui, ai: &mut dyn AiLink) -> Outcome {
    match dialogue(start, ui, ai) {
        Ok(o) | Err(o) => o,
    }
}

fn dialogue(start: &Start, ui: &mut dyn Ui, ai: &mut dyn AiLink) -> Step<Outcome> {
    let c = cancelled;
    // The fixed texts follow the language chosen at the entry; `other`
    // shows them in English.
    let lang = t::lang_of(start.language);
    let manual = tr(lang, t::MANUAL_WAY);
    ui.title(tr(lang, t::TITLE)).map_err(c)?;

    // The facts first: nothing is asked when there is nothing to send.
    let Some((exact, facts)) =
        facts::strip(&start.facts).and_then(|b| facts::check(b).map(|f| (b, f)))
    else {
        return Err(end(
            ui,
            &[tr(lang, t::FACTS_INVALID_LINE), manual],
            stop::FACTS_INVALID,
        ));
    };

    // The configuration to start from: the current file, or the
    // built-in defaults when there is none, read as root reads it.
    let current = match start.config.as_deref() {
        None => None,
        Some(b) => match pezate_config::parse_for(b, FORMAT) {
            Ok(cfg) => Some(cfg),
            Err(e) => {
                let line = fill(lang, t::CONFIG_INVALID_CODE, &[("code", e.code)]);
                return Err(end(ui, &[&line, manual], stop::CONFIG_INVALID));
            }
        },
    };
    let base: Config = match &current {
        Some(cfg) => cfg.clone(),
        None => match pezate_config::parse_for(b"", FORMAT) {
            Ok(cfg) => cfg,
            Err(e) => {
                let line = fill(lang, t::CONFIG_INVALID_CODE, &[("code", e.code)]);
                return Err(end(ui, &[&line, manual], stop::CONFIG_INVALID));
            }
        },
    };

    // A declared level that is not one of the four names cannot be
    // written back: stop before anything is asked (the root writer
    // refuses it too).
    let declared = current
        .as_ref()
        .map_or(Declaration::NotDeclared, |cfg| cfg.host.protection_level);
    if declared == Declaration::Invalid {
        return Err(end(
            ui,
            &[tr(lang, t::LEVEL_INVALID_LINE)],
            stop::PROTECTION_LEVEL_INVALID,
        ));
    }

    // The questions before anything is sent, one page each. On the
    // pages Esc goes back one page from every one of them but the
    // first; the line form has no way back and asks them in this
    // order once. After the facts were sent, Esc on the page of the
    // changes comes back here, at the consent page, with every answer
    // as it was (while the launcher can start a new AI part).
    let mut asked = Asked {
        given: Given::default(),
        tries: [0; 7],
    };
    let mut resume = None;
    // How many new AI parts were started, for either reason: going
    // back from the page of the changes or a refused key. Both count
    // toward the launcher's limit, so both use up the way back.
    let mut renewed = 0usize;
    loop {
        let used = ui.full() && renewed >= crate::AI_RENEW_MAX;
        let after = if ui.full() && ai.can_renew() {
            AfterSend::BackAgain
        } else if used {
            AfterSend::BackUsed
        } else {
            AfterSend::NoBack
        };
        match ask_before_sending(
            start, ui, lang, declared, &facts, exact, &mut asked, resume, after,
        ) {
            Ok(()) => {}
            Err(Left::Out(o)) => return Err(o),
            // The first page does not go back.
            Err(Left::Back) => return Err(Outcome::Stop(stop::CANCELLED)),
        }
        let proposal_bytes = match send_and_receive(start, ui, lang, ai, &asked.given, exact)? {
            Answer::Proposal(p) => p,
            Answer::KeyRefused(status) => {
                // The key is wiped at once: it is never sent again.
                // The person types a new one on the key's page, with
                // every other answer as it was, and is asked to
                // consent again; a new AI part gets the request.
                drop(asked.given.key.take());
                asked.given.key_erased = false;
                renew_ai(ui, lang, ai)?;
                renewed += 1;
                asked.given.key_refused = Some(status);
                resume = Some(Page::Key);
                continue;
            }
        };
        // Whether the page of the changes goes back: asked again now,
        // the launcher's limit may have been reached.
        let back = ui.full() && ai.can_renew();
        let shown = After {
            start,
            lang,
            base: &base,
            current: current.as_ref(),
            facts: &facts,
            back,
            used: used && !back,
        };
        match after_answer(&shown, ui, &mut asked.given, proposal_bytes) {
            Ok(o) => return Ok(o),
            Err(Left::Out(o)) => return Err(o),
            Err(Left::Back) => {
                // Nothing of the answer is kept: the proposal, the
                // changes and the choices were dropped with the round.
                // The socket to this AI part is closed before the
                // launcher starts a new one; that takes a while, and
                // the page says so meanwhile.
                renew_ai(ui, lang, ai)?;
                renewed += 1;
                asked.given.answer_dropped = true;
                resume = Some(Page::Consent);
            }
        }
    }
}

/// Ask the launcher for a new AI part in place of the one asked before
/// ([`AiLink::renew`], which closes the socket to it first). That takes
/// a while, and the page says so meanwhile. When none comes, the setup
/// ends.
fn renew_ai(ui: &mut dyn Ui, lang: Lang, ai: &mut dyn AiLink) -> Step<()> {
    say(ui, tr(lang, t::RENEW_STARTING_LINE)).map_err(cancelled)?;
    ui.show().map_err(cancelled)?;
    if ai.renew().is_err() {
        return Err(end(
            ui,
            &[tr(lang, t::RENEW_FAILED_LINE), tr(lang, t::MANUAL_WAY)],
            stop::AI_FAILED,
        ));
    }
    Ok(())
}

/// What [`send_and_receive`] got from the AI part.
enum Answer {
    /// The bytes of the proposal.
    Proposal(Secret),
    /// The AI service refused the API key (`ai_unauthorized`, HTTP 401
    /// or 403, the status here), on the pages while the launcher can
    /// start a new AI part: the key is typed again.
    KeyRefused(String),
}

/// The HTTP status of an `ai_unauthorized` refusal (the form of
/// [`frame::refusal_ok`]) when it is 401 or 403.
fn key_refusal(p: &[u8]) -> Option<String> {
    if !frame::refusal_ok(p) {
        return None;
    }
    let s = std::str::from_utf8(p).ok()?;
    let mut parts = s.split(' ');
    if parts.next()? != "ai_unauthorized" {
        return None;
    }
    parts
        .find_map(|p| p.strip_prefix("status="))
        .filter(|n| matches!(*n, "401" | "403"))
        .map(str::to_string)
}

/// Send the answers and the facts to the AI part and read its answer:
/// the bytes of the proposal, or the end of the dialogue with the
/// reason (a refusal, no answer, too little time left).
fn send_and_receive(
    start: &Start,
    ui: &mut dyn Ui,
    lang: Lang,
    ai: &mut dyn AiLink,
    g: &Given,
    exact: &[u8],
) -> Step<Answer> {
    let c = cancelled;
    let manual = tr(lang, t::MANUAL_WAY);
    let Some(a) = g.to_send() else {
        return Err(Outcome::Stop(stop::CANCELLED));
    };
    // The answer may take up to ANSWER_TIMEOUT, and the front then needs
    // AFTER_ANSWER_MARGIN to check and show it and hand the bundle over.
    // With less time left in the front's budget, the setup could be cut
    // short after the facts and the key were sent: stop before sending
    // anything.
    if ai.time_left() < ANSWER_TIMEOUT + AFTER_ANSWER_MARGIN {
        return Err(end(
            ui,
            &[tr(lang, t::TOO_LITTLE_TIME_LINE), manual],
            stop::TOO_LITTLE_TIME,
        ));
    }

    // Nothing reaches the AI part before this point.
    say(ui, tr(lang, t::ASKING_LINE)).map_err(c)?;
    ui.show().map_err(c)?;
    let language = language_payload(start.language, g.language_name.as_deref());
    let sent = ai
        .send(frame::AI_ENDPOINT, a.endpoint.as_bytes())
        .and_then(|()| ai.send(frame::AI_MODEL, a.model.as_bytes()))
        .and_then(|()| ai.send(frame::AI_LANGUAGE, language.as_bytes()))
        .and_then(|()| ai.send(frame::AI_KEY, a.key.as_ref()))
        .and_then(|()| ai.send(frame::AI_FACTS, exact))
        .and_then(|()| ai.finish_sending());
    if sent.is_ok() {
        wait_for_answer(ui, ai, lang).map_err(c)?;
    }
    let mut answer = sent.ok().and_then(|()| ai.receive().ok());
    // The AI part says so before it sends the same request once more
    // (the first answer was not in the proposal's form). Only once: a
    // second notice is not an answer.
    if let Some((tag, _)) = &answer {
        if *tag == frame::AI_RETRY {
            say(ui, tr(lang, t::RETRY_LINE)).map_err(c)?;
            ui.show().map_err(c)?;
            wait_for_answer(ui, ai, lang).map_err(c)?;
            answer = ai.receive().ok();
        }
    }
    match answer {
        Some((tag, p)) if tag == frame::AI_PROPOSAL => Ok(Answer::Proposal(p)),
        // The key was refused: on the pages, while a new AI part can be
        // started, it is typed again. Otherwise (the line form, no
        // launcher, the limit reached) the setup ends as for any
        // refusal.
        Some((tag, p))
            if tag == frame::AI_REFUSED
                && ui.full()
                && ai.can_renew()
                && key_refusal(p.as_ref()).is_some() =>
        {
            Ok(Answer::KeyRefused(
                key_refusal(p.as_ref()).unwrap_or_default(),
            ))
        }
        // The AI part may have been taken over: its refusal is shown only
        // when it has the form of a fixed code, and then through ident.
        Some((tag, p)) if tag == frame::AI_REFUSED && frame::refusal_ok(p.as_ref()) => {
            let code = pezate_render::ident(&String::from_utf8_lossy(p.as_ref()));
            let line = fill(lang, t::REFUSED_CODE, &[("code", &code)]);
            let stopped = end(
                ui,
                &[&line, tr(lang, t::REFUSED_SENTENCE), manual],
                stop::AI_REFUSED,
            );
            // The launcher clears the screen before its last line, so the
            // code (and the HTTP status) goes to it too.
            Err(match frame::stop_detail(p.as_ref()) {
                Some(d) => Outcome::StopDetail(stop::AI_REFUSED, d),
                None => stopped,
            })
        }
        _ => Err(end(
            ui,
            &[tr(lang, t::AI_FAILED_LINE), manual],
            stop::AI_FAILED,
        )),
    }
}

/// What [`after_answer`] works from: nothing of it comes from an AI's
/// answer.
struct After<'a> {
    start: &'a Start,
    lang: Lang,
    /// The configuration to start from (the current file or the
    /// defaults), before any answer of this setup is set in it.
    base: &'a Config,
    current: Option<&'a Config>,
    facts: &'a Facts,
    /// Esc goes back from the page of the changes.
    back: bool,
    /// The facts were sent again [`crate::AI_RENEW_MAX`] times (after
    /// going back or a refused key): the page of the changes says why
    /// there is no way back
    /// ([`t::NO_BACK_LEFT_LINE`]).
    used: bool,
}

/// From the AI part's answer to the bundle: read the proposal again,
/// show the changes, let the person choose, check, show the difference
/// and build the bundle. Everything made here from the answer is
/// dropped when it returns; [`Left::Back`] when the person went back
/// from the page of the changes (nothing of them was taken).
fn after_answer(
    w: &After<'_>,
    ui: &mut dyn Ui,
    g: &mut Given,
    proposal_bytes: Secret,
) -> Moved<Outcome> {
    let c = cancelled;
    let lang = w.lang;
    let start = w.start;
    let facts = w.facts;
    let current = w.current;
    let manual = tr(lang, t::MANUAL_WAY);
    let Some(ToSend {
        endpoint, model, ..
    }) = g.to_send()
    else {
        return Err(Outcome::Stop(stop::CANCELLED).into());
    };
    let (endpoint, model) = (endpoint.to_string(), model.to_string());
    let language_name = g.language_name.clone();
    let level = g.level;
    // A new copy for this answer: nothing set in it is kept for the
    // next round.
    let mut base = w.base.clone();

    // The front reads the proposal again with the same strict reader:
    // the AI part may have been taken over.
    let invalid = |ui: &mut dyn Ui, e: &dyn std::fmt::Display| {
        let line = fill(lang, t::PROPOSAL_INVALID_CODE, &[("code", &e.to_string())]);
        end(ui, &[&line, manual], stop::PROPOSAL_INVALID)
    };
    let propose = match pezate_setup_proposal::read(proposal_bytes.as_ref()) {
        Ok(Proposal::Propose(p)) => p,
        Ok(Proposal::Ask(_)) => {
            return Err(invalid(ui, &pezate_setup_proposal::codes::BAD_KIND).into());
        }
        Err(e) => return Err(invalid(ui, &e).into()),
    };
    drop(proposal_bytes);

    // What the person typed or chose, set by the front (the proposal cannot name
    // any [ai] key).
    base.ai.endpoint = Some(endpoint);
    base.ai.model = model;
    base.ai.language = start.language.tag().to_string();
    base.ai.language_name = language_name;
    // The level the person chose, when none was declared.
    if let Some(l) = level {
        base.host.protection_level = Declaration::Declared(l);
    }

    // All changes merged once: every change is checked (all or nothing)
    // and gets the mark the machine decides from the values.
    let all = match pezate_setup_proposal::apply(&base, &propose.changes, &facts.inventory, FORMAT)
    {
        Ok(m) => m,
        Err(e) => return Err(invalid(ui, &e).into()),
    };

    // The proposal screen: how to tell the AI's lines, the AI's summary
    // once, then pezate's legend of the marks when a change carries one,
    // then each change.
    heading(ui, lang, t::STEP_CHANGES).map_err(c)?;
    blank(ui).map_err(c)?;
    // First, so that it is seen at once: why Esc does not go back.
    if w.used {
        say(ui, tr(lang, t::NO_BACK_LEFT_LINE)).map_err(c)?;
        blank(ui).map_err(c)?;
    }
    // The note right above the AI's lines, with no empty line between.
    say(ui, tr(lang, t::AI_LINES_NOTE)).map_err(c)?;
    say(ui, tr(lang, t::AI_NOT_CHECKED_NOTE)).map_err(c)?;
    ai_lines(ui, &propose.summary).map_err(c)?;
    let in_effect = propose.changes.len() - all.applied.len();
    if in_effect > 0 || all.applied.is_empty() {
        blank(ui).map_err(c)?;
    }
    if in_effect > 0 {
        let count = in_effect.to_string();
        let line = fill(lang, t::ALREADY_IN_EFFECT_COUNT, &[("count", &count)]);
        say(ui, &line).map_err(c)?;
    }
    if all.applied.is_empty() {
        say(ui, tr(lang, t::NOTHING_PROPOSED_LINE)).map_err(c)?;
    }
    // pezate's own change, asked after the AI's.
    let own = own_all_security(&base, &all.applied, &facts.inventory);
    if own.is_some() || all.applied.iter().any(|a| a.mark.is_some()) {
        // The legend's first line, then its list after an empty line.
        blank(ui).map_err(c)?;
        for (i, l) in mark_legend(lang).iter().enumerate() {
            if i == 1 {
                blank(ui).map_err(c)?;
            }
            say(ui, l).map_err(c)?;
        }
        // The level the person chose shows later in the difference as a
        // line marked [LOWER]; say why, so that it is not read as the
        // AI's doing.
        if level_line_lowered(current, &base) {
            blank(ui).map_err(c)?;
            say(ui, tr(lang, t::MARK_LEVEL_LOWER)).map_err(c)?;
        }
    }
    let n = all.applied.len() + usize::from(own.is_some());
    // The AI's changes, then pezate's own: one list, taken or left one
    // by one. Every answer is the line form's (`y` or `n`).
    let mut items = change_items(lang, &base, &propose.changes, &all.applied, n);
    if let Some((_, a)) = &own {
        items.push(all_security_item(lang, &base, a, n));
    }
    // With `back`, Esc goes back to the consent page: nothing of this
    // page is taken, and the answer is dropped with everything made
    // from it here.
    let Some(taken) = ui.changes_nav(&items, w.back).map_err(c)? else {
        return Err(Left::Back);
    };
    let took = |k: usize| taken.get(k).copied().unwrap_or(false);
    let mut chosen = Vec::new();
    for (k, a) in all.applied.iter().enumerate() {
        if took(k) {
            if let Some(change) = propose.changes.get(a.index) {
                chosen.push(change.clone());
            }
        }
    }
    if let Some((change, _)) = own {
        if took(all.applied.len()) {
            chosen.push(change);
        }
    }

    let checked = |ui: &mut dyn Ui, code: &str| {
        let line = fill(lang, t::CHECK_FAILED_CODE, &[("code", code)]);
        end(ui, &[&line, manual], stop::CHECK_FAILED)
    };
    let checked_code = |ui: &mut dyn Ui, code: &'static str| {
        let line = fill(lang, t::CHECK_FAILED_CODE, &[("code", code)]);
        end(ui, &[&line, manual], code)
    };
    let merged = match pezate_setup_proposal::apply(&base, &chosen, &facts.inventory, FORMAT) {
        Ok(m) => m,
        Err(e) => return Err(checked(ui, e.code).into()),
    };
    // The checks pezate-config-apply runs on the same file that need no
    // file of the host: the strict [ai] rules and the diff's limit.
    if let Err(e) = pezate_config::ai::check(&merged.config.ai) {
        return Err(checked(ui, e.code).into());
    }
    let diff = match pezate_config_diff::diff(current, &merged.config) {
        Ok(d) => d,
        Err(e) => return Err(checked(ui, e.code).into()),
    };
    if asked_count(&diff) > MAX_MARKED_LINES {
        return Err(end(
            ui,
            &[tr(lang, t::TOO_MANY_MARKS_LINE), manual],
            stop::TOO_MANY_MARKS,
        )
        .into());
    }
    blank(ui).map_err(c)?;
    // The diff is pezate-config-diff's, the same code the root screen
    // uses. The endpoint and model the person typed show there as
    // [DESTINATION]: where the data of later plans is sent changes, so
    // the root screen asks y for each such line on its own. Its fixed
    // sentences are wrapped as pezate's other lines; the lines of the
    // changes (keys, values and marks) are shown as they are.
    let fixed = diff_fixed_lines(lang, &diff);
    let text = diff_text(lang, &diff);
    let mut result = vec![ResultLine::Own(tr(lang, t::RESULT_HEADER).to_string())];
    for line in text.strip_suffix('\n').unwrap_or(&text).split('\n') {
        if fixed.iter().any(|f| f == line) {
            result.push(ResultLine::Own(line.to_string()));
        } else {
            result.push(ResultLine::Exact(line.to_string()));
        }
    }
    for line in &result {
        match line {
            ResultLine::Own(l) => say(ui, l).map_err(c)?,
            ResultLine::Exact(l) => say_raw(ui, l).map_err(c)?,
        }
    }

    let base_sha = bundle::base_sha256(start.config.as_deref());
    let Some(key) = g.key.as_ref() else {
        return Err(Outcome::Stop(stop::CANCELLED).into());
    };
    let b = match bundle::build(&base_sha, &merged.toml, start.language.tag(), key) {
        Ok(b) => b,
        Err(e) => {
            let code = match e {
                bundle::BundleError::TooLarge => stop::BUNDLE_TOO_LARGE,
                bundle::BundleError::Bytes => stop::CHECK_FAILED,
            };
            return Err(checked_code(ui, code).into());
        }
    };
    // The one copy of the key is wiped: it is in the bundle now.
    drop(g.key.take());
    // Nothing is asked here, on pages or in line form: the root screen
    // asks, and the one typed `y` before anything is written is its
    // own. The pages end here and the difference, said above, is
    // written in line form, where it stays on the terminal.
    ui.hand_off().map_err(c)?;
    blank(ui).map_err(c)?;
    say(ui, tr(lang, t::HANDOFF_LINE)).map_err(c)?;
    Ok(Outcome::Bundle(b))
}

/// Whether the difference from `current` to `base` (the starting point
/// with the level the person chose, before any change of the AI) holds
/// the protection level's line marked [LOWER].
pub fn level_line_lowered(current: Option<&Config>, base: &Config) -> bool {
    pezate_config_diff::diff(current, base).is_ok_and(|d| {
        d.changes
            .iter()
            .any(|c| c.key == LEVEL_KEY && c.mark == Some(pezate_config_diff::Mark::Lower))
    })
}

/// [`t::MARK_LEGEND`] in `lang`: the first line, then each mark's line
/// with its two leading spaces.
pub fn mark_legend(lang: Lang) -> Vec<String> {
    let mut out = vec![tr(lang, t::MARK_LEGEND[0]).to_string()];
    for l in [t::MARK_WIDEN, t::MARK_NARROW, t::MARK_LOWER, t::MARK_REMOVE] {
        out.push(format!("  {}", tr(lang, l)));
    }
    out
}

/// The fixed sentences of [`diff_text`] for `d` in `lang`: the lines
/// that are pezate's own text, not a change.
pub fn diff_fixed_lines(lang: Lang, d: &Diff) -> Vec<String> {
    let (n, m) = (d.changes.len().to_string(), d.marked_count().to_string());
    vec![
        tr(lang, t::DIFF_MISSING).to_string(),
        tr(lang, t::DIFF_NO_CHANGES).to_string(),
        fill(lang, t::DIFF_COUNT, &[("n", &n), ("m", &m)]),
        format!("    {}", tr(lang, pezate_config_diff::NOTE_ALL_SECURITY)),
    ]
}

/// The diff's text form (`pezate_config_diff`) in `lang`: its fixed
/// lines are translated; the lines of the changes (keys, values and
/// marks) are shown as they are.
pub fn diff_text(lang: Lang, d: &Diff) -> String {
    let text = d.to_text();
    if lang == Lang::En {
        return text;
    }
    let count = format!("{} changes, {} marked.", d.changes.len(), d.marked_count());
    let note = format!("    {}", pezate_config_diff::NOTE_ALL_SECURITY);
    text.split('\n')
        .map(|l| {
            if l == t::DIFF_MISSING {
                tr(lang, t::DIFF_MISSING).to_string()
            } else if l == t::DIFF_NO_CHANGES {
                tr(lang, t::DIFF_NO_CHANGES).to_string()
            } else if l == note {
                format!("    {}", tr(lang, pezate_config_diff::NOTE_ALL_SECURITY))
            } else if l == count {
                let (n, m) = (d.changes.len().to_string(), d.marked_count().to_string());
                fill(lang, t::DIFF_COUNT, &[("n", &n), ("m", &m)])
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The dialogue on full-screen pages ([`FullUi`], over
//! pezate-setup-screen).
//!
//! What the dialogue says is collected and shown as the text of the
//! page of the next question; a question with a [`Menu`] is a page of
//! choices, any other a field. Every answer goes back to the dialogue
//! as the line a person would have typed, so the checks, the defaults
//! that the dialogue marks, the three tries and the stop reasons are
//! those of the line form. What differs, on purpose:
//!
//! - A question with choices shows a question and choices of its own,
//!   never the line form's prompt with its `[Y/n]`. The marked choice
//!   is the one the cursor is on, and the dialogue says where it
//!   starts: at the consent page on "Do not send", so Enter alone
//!   does not send.
//! - The API key is shown as one `*` for each character typed (and
//!   the count when the stars do not fit); the page gets only that
//!   count, never a byte of the key.
//! - Why an answer typed into a field was refused is shown under the
//!   field, after `! `, until something is typed.
//! - Before the facts are sent, Esc goes back one page (from every
//!   page of the dialogue but its first, where it opens the question
//!   before stopping). The answers given are kept and shown again: the
//!   choice the cursor starts on, the text a field starts with, or, for
//!   the API key, a line that says a key was received and that Enter
//!   alone keeps it. The consent page starts again on "Do not send".
//!   What the dialogue does with an answer that changed is its own
//!   ([`crate::flow`]).
//! - While the AI part works, a line shows how long the wait has
//!   been, and Ctrl-C stops the setup; Esc does nothing there.
//! - On the page of the changes, after the facts were sent, Esc goes
//!   back to the consent page while the launcher can still start a new
//!   AI part ([`crate::flow::AiLink::can_renew`]), after one question
//!   whose first choice stays on the page: the AI's answer is
//!   dropped, and Send sends the facts again to a new AI part. When it
//!   cannot, Esc opens the question before stopping, with a line that
//!   says why there is no way back.
//! - Before the bundle is handed over the pages end and the
//!   difference is written in line form ([`Ui::hand_off`]). No
//!   question is asked there: the one typed `y` before anything is
//!   written is asked by the root part, after it dropped the input
//!   the terminal had received.
//! - Stopping (Ctrl-C and its kin, after one question) ends the
//!   dialogue as cancelled at any page.
//!
//! When the dialogue ends, the pages are left and its last lines are
//! written in line form, so they stay on the terminal.

use std::time::Duration;

use pezate_i18n::Lang;
use pezate_setup_screen::{
    BackAsk, Block, Choice, Extra, Form, Page, Picked, Shown, Sink, Stopped,
};
use pezate_term::Device;

use crate::secret::Secret;
use crate::texts::{self as t, fill, tr};
use crate::ui::{Cancelled, ChangeItem, Menu, Nav, Reason, Ui};

/// `body` with what the page asks at its end, after an empty row.
fn with(mut body: Vec<Block>, ask: Option<&str>) -> Vec<Block> {
    if let Some(ask) = ask {
        if !body.is_empty() {
            body.push(Block::Blank);
        }
        body.push(Block::Own(ask.trim_end().to_string()));
    }
    body
}

fn stopped(_: Stopped) -> Cancelled {
    Cancelled
}

/// A line typed into a field that shows it (a name, an endpoint, a
/// model; never the API key, which goes to [`SecretSink`]). It is an
/// ordinary `String` and nothing wipes it when it is dropped:
/// [`Ui::ask`] hands a copy to the dialogue as the answer, and
/// overwrites only the bytes this buffer holds at that moment (bytes
/// the `String` left behind when it grew are not reached). Nothing
/// that has to stay secret may be typed into such a field.
struct LineSink(String);

impl Sink for LineSink {
    fn push(&mut self, c: char) {
        // As long as a line of the line form can get.
        if self.0.len() < crate::term::LINE_MAX {
            self.0.push(c);
        }
    }
    fn pop(&mut self) {
        self.0.pop();
    }
    fn clear(&mut self) {
        self.0.clear();
    }
    fn shown(&self) -> Shown<'_> {
        Shown::Text(&self.0)
    }
}

/// The key as it is typed: bytes in a [`Secret`] that is wiped when
/// dropped. One byte more than the longest key is kept, so that the
/// dialogue refuses a longer one as the line form does.
struct SecretSink {
    buf: Secret,
    len: usize,
}

impl Sink for SecretSink {
    fn push(&mut self, c: char) {
        let mut b = [0u8; 4];
        for byte in c.encode_utf8(&mut b).bytes() {
            if let Some(slot) = self.buf.as_mut().get_mut(self.len) {
                *slot = byte;
                self.len += 1;
            }
        }
        crate::secret::wipe(&mut b);
    }
    fn pop(&mut self) {
        // One character: its last byte and the bytes that continue it.
        while self.len > 0 {
            self.len -= 1;
            let byte = std::mem::take(&mut self.buf.as_mut()[self.len]);
            if byte & 0xc0 != 0x80 {
                break;
            }
        }
    }
    fn clear(&mut self) {
        crate::secret::wipe(self.buf.as_mut());
        self.len = 0;
    }
    /// Only how many characters were typed: the first byte of each
    /// (a byte that does not continue a character). No byte of the key
    /// leaves this buffer.
    fn shown(&self) -> Shown<'_> {
        let typed = self.buf.as_ref().get(..self.len).unwrap_or_default();
        Shown::Stars(typed.iter().filter(|b| **b & 0xc0 != 0x80).count())
    }
}

/// The dialogue on the pages of `form`.
pub struct FullUi<D: Device> {
    form: Form<D>,
    /// The step's name on the band and its help.
    step: String,
    help: String,
    /// Said and not yet on a page that was answered.
    body: Vec<Block>,
    /// The question asked last and the text of its page: when the same
    /// question is asked again (the answer was refused, or the page's
    /// key showed more), the page shows that text again.
    last: Option<(String, Vec<Block>)>,
    /// The page shown while the program works ([`Ui::show`]).
    working: Vec<Block>,
    /// The language of the dialogue's texts, as the last heading said.
    lang: Lang,
}

impl<D: Device> FullUi<D> {
    /// The dialogue on `form`.
    pub fn new(form: Form<D>) -> FullUi<D> {
        FullUi {
            form,
            step: String::new(),
            help: String::new(),
            body: Vec::new(),
            last: None,
            working: Vec::new(),
            lang: Lang::En,
        }
    }

    fn push(&mut self, block: Block) -> Result<(), Cancelled> {
        if self.form.is_full() {
            self.body.push(block);
            Ok(())
        } else {
            self.form.write(&[block]).map_err(stopped)
        }
    }

    /// The page of the question `prompt`: what was said since the last
    /// answer, after the text of the same question when it is asked
    /// again. `ask` is what the page asks (its question or the field's
    /// prompt), put at the end of the text.
    ///
    /// For a field that is asked again, what was said since (why the
    /// answer was refused) is not text of the page: it is given back
    /// as the note to show under the field.
    fn page(&mut self, prompt: &str, ask: Option<&str>, field: bool) -> (Page, Option<String>) {
        let mut said = std::mem::take(&mut self.body);
        while said.last() == Some(&Block::Blank) {
            said.pop();
        }
        let (body, note) = match self.last.take() {
            Some((p, before)) if p == prompt && field => {
                let why: Vec<&str> = said
                    .iter()
                    .filter_map(|b| match b {
                        Block::Own(s) | Block::Exact(s) => Some(s.as_str()),
                        Block::Ai(_) | Block::Blank => None,
                    })
                    .collect();
                (before, Some(why.join(" ")).filter(|w| !w.is_empty()))
            }
            Some((p, mut before)) if p == prompt => {
                // The question itself is put again at the end.
                if ask.is_some() {
                    before.pop();
                    while before.last() == Some(&Block::Blank) {
                        before.pop();
                    }
                }
                if !said.is_empty() {
                    before.push(Block::Blank);
                }
                before.append(&mut said);
                (with(before, ask), None)
            }
            _ => (with(said, ask), None),
        };
        self.last = Some((prompt.to_string(), body.clone()));
        let page = Page {
            step: self.step.clone(),
            body,
            help: self.help.clone(),
        };
        (page, note)
    }

    /// Whether the page shown last was left by going back. Then what
    /// was said for it and not shown, and the question asked last, are
    /// dropped: the page gone back to says its own text again.
    fn gone_back(&mut self) -> bool {
        if !self.form.went_back() {
            return false;
        }
        self.body.clear();
        self.last = None;
        true
    }

    /// Leave the pages; what was said and not answered is written in
    /// line form.
    fn leave(&mut self) -> Result<(), Cancelled> {
        if self.form.is_full() {
            self.form.to_lines().map_err(stopped)?;
            let mut body = std::mem::take(&mut self.body);
            while body.first() == Some(&Block::Blank) {
                body.remove(0);
            }
            self.form.write(&body).map_err(stopped)?;
        }
        Ok(())
    }
}

impl<D: Device> Ui for FullUi<D> {
    fn full(&self) -> bool {
        self.form.is_full()
    }

    /// Nothing: the title is on the band of every page.
    fn title(&mut self, _: &str) -> Result<(), Cancelled> {
        Ok(())
    }

    /// The band and the help change; what was said since the last
    /// answer (the line that confirms it) stays at the top of the next
    /// page, so nothing said is lost and no page is only a line.
    fn heading(&mut self, lang: Lang, name: &'static str) -> Result<(), Cancelled> {
        self.blank()?;
        self.last = None;
        self.lang = lang;
        self.step = tr(lang, name).to_string();
        self.help = tr(lang, t::step_help(name)).to_string();
        Ok(())
    }

    fn say(&mut self, s: &str) -> Result<(), Cancelled> {
        self.push(Block::Own(s.to_string()))
    }

    fn say_raw(&mut self, s: &str) -> Result<(), Cancelled> {
        self.push(Block::Exact(s.to_string()))
    }

    fn blank(&mut self) -> Result<(), Cancelled> {
        if self.form.is_full() && matches!(self.body.last(), None | Some(Block::Blank)) {
            return Ok(());
        }
        self.push(Block::Blank)
    }

    fn ai(&mut self, text: &str) -> Result<(), Cancelled> {
        self.push(Block::Ai(text.to_string()))
    }

    /// The notice that the program is working, drawn at once.
    fn show(&mut self) -> Result<(), Cancelled> {
        if !self.form.is_full() {
            return Ok(());
        }
        // It is on the screen while the program works; the page of
        // the next question starts without it.
        self.working = std::mem::take(&mut self.body);
        let page = Page {
            step: self.step.clone(),
            body: self.working.clone(),
            help: self.help.clone(),
        };
        self.form.show(&page).map_err(stopped)
    }

    /// The working page again with one line under it: how long the
    /// wait has been, and that Ctrl-C stops. Then the keys that came
    /// in are taken: Ctrl-C (and its kin) stops the setup at once, as
    /// cancelled; nothing was written. Esc does nothing here.
    fn waiting(&mut self, lang: Lang, waited: Duration) -> Result<(), Cancelled> {
        if !self.form.is_full() {
            return Ok(());
        }
        let secs = waited.as_secs();
        let time = format!("{}:{:02}", secs / 60, secs % 60);
        let mut body = self.working.clone();
        if !body.is_empty() {
            body.push(Block::Blank);
        }
        body.push(Block::Own(fill(lang, t::WAITING_LINE, &[("time", &time)])));
        let page = Page {
            step: self.step.clone(),
            body,
            help: self.help.clone(),
        };
        self.form.show(&page).map_err(stopped)?;
        self.form.poll_stop().map_err(stopped)
    }

    fn is_terminal(&mut self) -> bool {
        true
    }

    /// [`Ui::ask_nav`] with no way back and an empty field.
    fn ask(&mut self, prompt: &str, quiet: bool, menu: Option<&Menu>) -> Result<String, Cancelled> {
        self.ask_nav(prompt, quiet, menu, Nav::default())?
            .ok_or(Cancelled)
    }

    /// With a menu: a page with the menu's question and its choices,
    /// the cursor on the one the menu starts on; the answer is the
    /// choice Enter was pressed on, or the answer of the menu's key.
    /// The line form's prompt is not shown with a menu. Without a
    /// menu: a field under the prompt, starting with `nav.prefill`.
    /// `quiet` needs nothing here: every page drops what was typed
    /// before it was shown. With `nav.back`, Esc goes back one page
    /// (`Ok(None)`), and what was said for this page is dropped.
    fn ask_nav(
        &mut self,
        prompt: &str,
        _quiet: bool,
        menu: Option<&Menu>,
        nav: Nav<'_>,
    ) -> Result<Option<String>, Cancelled> {
        if !self.form.is_full() {
            return Err(Cancelled);
        }
        let Some(menu) = menu else {
            let (page, note) = self.page(prompt, Some(prompt), true);
            let mut line = LineSink(String::new());
            nav.prefill.chars().for_each(|c| line.push(c));
            self.form.set_back(nav.back);
            let answered = self.form.field(&page, &mut line, note.as_deref());
            self.form.set_back(false);
            let answer = line.0.clone();
            let mut typed = std::mem::take(&mut line.0).into_bytes();
            crate::secret::wipe(&mut typed);
            if answered.is_err() && self.gone_back() {
                return Ok(None);
            }
            answered.map_err(stopped)?;
            return Ok(Some(answer));
        };
        let (page, _) = self.page(prompt, menu.question.as_deref(), false);
        let choices: Vec<Choice> = menu
            .choices
            .iter()
            .map(|c| Choice {
                label: c.label.clone(),
                detail: c.detail.iter().cloned().map(Block::Own).collect(),
            })
            .collect();
        let extra = menu.extra.as_ref().map(|k| Extra {
            key: k.key,
            hint: k.hint.clone(),
        });
        self.form.set_back(nav.back);
        let picked = self.form.radio(&page, &choices, menu.start, extra.as_ref());
        self.form.set_back(false);
        if picked.is_err() && self.gone_back() {
            return Ok(None);
        }
        let answer = match (picked.map_err(stopped)?, &menu.extra) {
            (Picked::Key, Some(k)) => Some(&k.answer),
            (Picked::Choice(n), _) => menu.choices.get(n).map(|c| &c.answer),
            (Picked::Key, None) => None,
        };
        // Never the empty line, which could be a yes.
        answer.cloned().map(Some).ok_or(Cancelled)
    }

    /// [`FullUi::secret_nav`] with no way back.
    fn secret(&mut self, prompt: &str, max: usize) -> Result<Secret, Cancelled> {
        self.secret_nav(prompt, max, false)?.ok_or(Cancelled)
    }

    /// A field that shows one `*` for each character typed and nothing
    /// else of it ([`SecretSink::shown`]); it always starts empty.
    /// After it the key reader drops what it held ([`Form::forget`]).
    /// With `back`, Esc goes back one page (`Ok(None)`); what was typed
    /// is wiped with the field's buffer.
    fn secret_nav(
        &mut self,
        prompt: &str,
        max: usize,
        back: bool,
    ) -> Result<Option<Secret>, Cancelled> {
        self.secret_noted(prompt, max, back, None)
    }

    /// [`FullUi::secret_nav`]; `note`, when given, is the line under
    /// the field in place of what was said since the page was asked
    /// before.
    fn secret_noted(
        &mut self,
        prompt: &str,
        max: usize,
        back: bool,
        note: Option<&str>,
    ) -> Result<Option<Secret>, Cancelled> {
        if !self.form.is_full() {
            return Err(Cancelled);
        }
        let (page, said) = self.page(prompt, Some(prompt), true);
        let note = note.map(str::to_string).or(said);
        let mut sink = SecretSink {
            buf: Secret::zeroed(max + 1),
            len: 0,
        };
        self.form.set_back(back);
        let answered = self.form.field(&page, &mut sink, note.as_deref());
        self.form.set_back(false);
        self.form.forget();
        if answered.is_err() && self.gone_back() {
            // The buffer is wiped when it is dropped here.
            return Ok(None);
        }
        answered.map_err(stopped)?;
        Ok(Some(sink.buf.prefix(sink.len)))
    }

    /// One page with a box for each change, all checked at first (as
    /// Enter alone includes a change in line form); nothing is written
    /// by this page: the root part shows the change again and asks
    /// before anything is written. Under each heading
    /// are pezate's values and then the reason: the AI's as rows that
    /// start with the AI prefix at the left edge, never beside a box.
    fn changes(&mut self, items: &[ChangeItem]) -> Result<Vec<bool>, Cancelled> {
        self.changes_nav(items, false)?.ok_or(Cancelled)
    }

    /// [`Ui::changes`]; with `back`, Esc goes back one page
    /// (`Ok(None)`) and nothing of the page is taken. Without it, Esc
    /// opens the question before stopping, with a line that says that
    /// the facts were sent and there is no way back.
    fn changes_nav(
        &mut self,
        items: &[ChangeItem],
        back: bool,
    ) -> Result<Option<Vec<bool>>, Cancelled> {
        if !self.form.is_full() {
            return Err(Cancelled);
        }
        let (page, _) = self.page("", None, false);
        self.last = None;
        let choices: Vec<Choice> = items
            .iter()
            .map(|item| {
                let mut detail = vec![
                    Block::Own(item.now.trim_start().to_string()),
                    Block::Own(item.proposed.trim_start().to_string()),
                ];
                if let Some(note) = &item.note {
                    detail.push(Block::Own(note.trim_start().to_string()));
                }
                match &item.reason {
                    Reason::Ai(text) => detail.push(Block::Ai(text.clone())),
                    Reason::Own(lines) => {
                        detail.extend(lines.iter().cloned().map(Block::Own));
                    }
                    Reason::None => {}
                }
                Choice {
                    label: item.heading.clone(),
                    detail,
                }
            })
            .collect();
        let mut taken = vec![true; items.len()];
        if back {
            // Esc goes back one page, after one question whose first
            // choice stays: the answer and the boxes would be lost.
            // Nothing of this page is taken.
            self.form.set_back(true);
            self.form.set_back_ask(Some(BackAsk {
                question: tr(self.lang, t::BACK_QUESTION).to_string(),
                stay: tr(self.lang, t::BACK_STAY).to_string(),
                go: tr(self.lang, t::BACK_GO).to_string(),
            }));
        } else {
            // No way back: Esc opens the question before stopping,
            // with a line that says why there is no way back.
            self.form
                .set_stop_note(Some(tr(self.lang, t::STOP_AFTER_SENT).to_string()));
        }
        let answered = self.form.checks(&page, &choices, &mut taken);
        self.form.set_stop_note(None);
        self.form.set_back_ask(None);
        self.form.set_back(false);
        if answered.is_err() && self.gone_back() {
            return Ok(None);
        }
        answered.map_err(stopped)?;
        Ok(Some(taken))
    }

    /// The pages end here: the terminal is given back (the input it
    /// received so far is dropped) and the difference, said just
    /// before, is written in line form. Nothing is asked and nothing
    /// is read after it.
    fn hand_off(&mut self) -> Result<(), Cancelled> {
        self.leave()
    }

    fn end(&mut self, lines: &[&str]) {
        if self.leave().is_err() {
            return;
        }
        let mut blocks = vec![Block::Blank];
        blocks.extend(lines.iter().map(|l| Block::Own((*l).to_string())));
        let _ = self.form.write(&blocks);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! How the dialogue talks to the person: in lines ([`LineUi`], over a
//! [`Term`]) or on full-screen pages (`crate::full::FullUi`).
//!
//! The dialogue ([`crate::flow`]) is one and the same for both. It says
//! its lines, asks its questions and gets every answer back as the
//! text a person would have typed in line form (`1`, `y`, `n`, `v`, a
//! name), and checks that text with the same code whichever way it was
//! chosen. A page only changes how an answer is chosen: it offers the
//! answers of a [`Menu`] to pick from in the place of a number to type.

use std::time::Duration;

use pezate_i18n::Lang;

use crate::secret::Secret;
use crate::term::Term;
use crate::texts::{self as t, tr};

/// The terminal failed or reached its end, or the person stopped the
/// setup: the dialogue ends and nothing is handed over.
#[derive(Debug)]
pub struct Cancelled;

/// How a question of the dialogue before anything is sent is asked
/// again and left: on a page, Esc may go back one page, and a field may
/// start with the answer given there before. The line form has no way
/// back and never starts a field with text.
#[derive(Debug, Clone, Copy, Default)]
pub struct Nav<'a> {
    /// Esc goes back one page from this question.
    pub back: bool,
    /// The text a field starts with (the answer given there before,
    /// when the person came back): Enter alone gives it again.
    pub prefill: &'a str,
}

/// One answer of a [`Menu`].
#[derive(Debug, Clone)]
pub struct MenuChoice {
    /// The answer as it is typed in line form (`1`, `y`).
    pub answer: String,
    /// What the page shows for it. A text of pezate's own.
    pub label: String,
    /// More lines of pezate's own under the label.
    pub detail: Vec<String>,
}

/// A key of a page that answers the question without a choice.
#[derive(Debug, Clone)]
pub struct MenuKey {
    /// The key, a letter.
    pub key: char,
    /// The answer as it is typed in line form (`v`).
    pub answer: String,
    /// Its key hint (`v Exact bytes`). A text of pezate's own.
    pub hint: String,
}

/// The answers a page offers for a question that the line form answers
/// with a number or a letter.
#[derive(Debug, Clone, Default)]
pub struct Menu {
    /// The page's own question, shown above the answers; the line
    /// form's prompt (with its `[Y/n]` and how to type) is never shown
    /// on a page. `None` when the text before says what is chosen.
    pub question: Option<String>,
    /// The answers, in the order shown.
    pub choices: Vec<MenuChoice>,
    /// The answer the cursor starts on (the mark is where the cursor
    /// is, and Enter answers with it).
    pub start: usize,
    /// A key that answers without a choice.
    pub extra: Option<MenuKey>,
}

/// Why a change is proposed, as shown under it.
#[derive(Debug, Clone)]
pub enum Reason {
    /// The AI's reason: every line of it starts with the AI prefix.
    Ai(String),
    /// Lines of pezate's own (a change pezate adds itself).
    Own(Vec<String>),
    /// Nothing is shown.
    None,
}

/// One change the person takes or leaves.
#[derive(Debug, Clone)]
pub struct ChangeItem {
    /// `Change k of n: [MARK] <key>`.
    pub heading: String,
    /// The line of the value now.
    pub now: String,
    /// The line of the value with the change.
    pub proposed: String,
    /// A fixed note under the values.
    pub note: Option<String>,
    /// Shown under them.
    pub reason: Reason,
    /// The question of the line form.
    pub prompt: &'static str,
}

/// A line of the difference handed to the root screen.
#[derive(Debug, Clone)]
pub enum ResultLine {
    /// A sentence of pezate's own, broken at spaces.
    Own(String),
    /// A line of a change (key, value, mark), shown as it is.
    Exact(String),
}

/// What the dialogue needs from the person's side.
pub trait Ui {
    /// Whether the answers are chosen on full-screen pages. The line
    /// form shows a numbered list where a page shows a [`Menu`].
    fn full(&self) -> bool;
    /// The first line of the dialogue.
    fn title(&mut self, s: &str) -> Result<(), Cancelled>;
    /// Start a step named `name` (one of the texts' step names).
    fn heading(&mut self, lang: Lang, name: &'static str) -> Result<(), Cancelled>;
    /// One of pezate's own lines, broken at spaces.
    fn say(&mut self, s: &str) -> Result<(), Cancelled>;
    /// A line that is not pezate's own sentence and is shown as it is.
    fn say_raw(&mut self, s: &str) -> Result<(), Cancelled>;
    /// Start a paragraph.
    fn blank(&mut self) -> Result<(), Cancelled>;
    /// Text written by the AI model.
    fn ai(&mut self, text: &str) -> Result<(), Cancelled>;
    /// What was said so far is on the screen before the program goes
    /// on working (the wait for the AI part).
    fn show(&mut self) -> Result<(), Cancelled>;
    /// Called about once a second while the program waits for the AI
    /// part, `waited` after [`Ui::show`]: a page shows the time and
    /// takes the keys that stop; the line form does nothing.
    fn waiting(&mut self, lang: Lang, waited: Duration) -> Result<(), Cancelled>;
    /// Whether the answers come from a terminal.
    fn is_terminal(&mut self) -> bool;
    /// Ask and give the answer as a line. With `quiet`, what is typed
    /// right after the question is shown is dropped too. A page offers
    /// the answers of `menu` when there is one, and a field otherwise.
    fn ask(&mut self, prompt: &str, quiet: bool, menu: Option<&Menu>) -> Result<String, Cancelled>;
    /// Ask for a secret of at most `max` bytes (one byte more is kept
    /// of a longer one, so that the caller refuses it).
    fn secret(&mut self, prompt: &str, max: usize) -> Result<Secret, Cancelled>;
    /// [`Ui::ask`] at a question that may be left by going back one
    /// page and whose field may start with text ([`Nav`]): `Ok(None)`
    /// when the person went back. What was said for the page and not
    /// shown is then dropped: the page gone back to says its own text
    /// again. The line form asks as [`Ui::ask`] does.
    fn ask_nav(
        &mut self,
        prompt: &str,
        quiet: bool,
        menu: Option<&Menu>,
        nav: Nav<'_>,
    ) -> Result<Option<String>, Cancelled> {
        let _ = nav;
        self.ask(prompt, quiet, menu).map(Some)
    }
    /// [`Ui::secret`] at a question that may be left by going back
    /// one page (`back`): `Ok(None)` when the person went back, and
    /// what was typed into the field is wiped. The line form asks as
    /// [`Ui::secret`] does.
    fn secret_nav(
        &mut self,
        prompt: &str,
        max: usize,
        back: bool,
    ) -> Result<Option<Secret>, Cancelled> {
        let _ = back;
        self.secret(prompt, max).map(Some)
    }

    /// [`Ui::secret_nav`] with `note` under the field (after `! `) until
    /// something is typed: why the page is asked again. The line form
    /// asks as [`Ui::secret_nav`] does.
    fn secret_noted(
        &mut self,
        prompt: &str,
        max: usize,
        back: bool,
        note: Option<&str>,
    ) -> Result<Option<Secret>, Cancelled> {
        let _ = note;
        self.secret_nav(prompt, max, back)
    }
    /// Show the changes and give, for each, whether it is taken.
    fn changes(&mut self, items: &[ChangeItem]) -> Result<Vec<bool>, Cancelled>;
    /// [`Ui::changes`] on a page that may be left by going back one
    /// page (`back`): `Ok(None)` when the person went back, and nothing
    /// of the page is answered. The line form asks as [`Ui::changes`]
    /// does.
    fn changes_nav(
        &mut self,
        items: &[ChangeItem],
        back: bool,
    ) -> Result<Option<Vec<bool>>, Cancelled> {
        let _ = back;
        self.changes(items).map(Some)
    }
    /// The last step before the bundle goes to the launcher. Nothing
    /// is asked here, in either form: the one question before anything
    /// is written is the root part's. The line form does nothing; the
    /// pages end here, and what was said and not yet answered (the
    /// difference) is written in line form, where it stays.
    fn hand_off(&mut self) -> Result<(), Cancelled>;
    /// The dialogue ends with these lines, after an empty one.
    fn end(&mut self, lines: &[&str]);
}

/// An answer to a yes/no question of the setup: `Some(true)` for Enter
/// alone or `y`, `Some(false)` for `n`, `N` or `no`, `None` for anything
/// else (`Y`, `yes` and yes in another language included), which asks
/// again.
pub fn yes_no(answer: &str) -> Option<bool> {
    match answer {
        "" | "y" => Some(true),
        "n" | "N" | "no" => Some(false),
        _ => None,
    }
}

/// Ask a yes/no question until [`yes_no`] takes the answer; any other
/// answer in `others` (`v` at the consent question) is returned as it
/// is. Typed-ahead input is dropped before each time it is asked, so a
/// stray Enter typed while waiting cannot answer it; with `quiet`, also
/// what is typed in the first [`QUIET_BEFORE_READ`] after it is shown.
/// The end of input, an error, the deadline and a terminal that is not
/// one stop (`Cancelled`): they never count as yes.
pub fn ask_yes_no(
    ui: &mut dyn Ui,
    prompt: &str,
    others: &[&str],
    quiet: bool,
    menu: Option<&Menu>,
) -> Result<Result<bool, String>, Cancelled> {
    loop {
        if !ui.is_terminal() {
            return Err(Cancelled);
        }
        let a = ui.ask(prompt, quiet, menu)?;
        if let Some(yes) = yes_no(&a) {
            return Ok(Ok(yes));
        }
        if others.contains(&a.as_str()) {
            return Ok(Err(a));
        }
    }
}

/// How long a question that sends or writes waits once it is on the
/// screen before it reads ([`LineUi`]): what is typed in that time
/// is dropped, so the second Enter of a double Enter at the question
/// before cannot answer it.
pub const QUIET_BEFORE_READ: Duration = Duration::from_millis(300);

/// The width pezate's own lines are wrapped to on `term`
/// ([`pezate_i18n::wrap_width`]: 72 columns, or the terminal's width
/// when it is narrower, but at least 40).
pub fn wrap_width(term: &mut dyn Term) -> usize {
    pezate_i18n::wrap_width(term.width())
}

/// The dialogue in lines, as it always was: every line is written to
/// the terminal as it is said, and every answer is a line typed.
pub struct LineUi<'a> {
    term: &'a mut dyn Term,
}

impl<'a> LineUi<'a> {
    /// The line form on `term`.
    pub fn new(term: &'a mut dyn Term) -> LineUi<'a> {
        LineUi { term }
    }

    /// `s`, one of pezate's own lines, as shown: wrapped
    /// ([`pezate_i18n::wrap`], which breaks no command, path, code or
    /// URL), the lines joined by line ends, with no line end after the
    /// last.
    fn wrapped(&mut self, s: &str) -> String {
        let width = wrap_width(self.term);
        pezate_i18n::wrap(s, width, t::KEEP_WHOLE).join("\n")
    }
}

impl Ui for LineUi<'_> {
    fn full(&self) -> bool {
        false
    }

    fn title(&mut self, s: &str) -> Result<(), Cancelled> {
        self.say(s)
    }

    /// An empty line, then the heading (`== <name> ==`, the name in
    /// `lang`). The step's first block brings the empty line under it.
    fn heading(&mut self, lang: Lang, name: &'static str) -> Result<(), Cancelled> {
        self.blank()?;
        self.say(&t::step_heading(tr(lang, name)))
    }

    fn say(&mut self, s: &str) -> Result<(), Cancelled> {
        let text = self.wrapped(s);
        self.say_raw(&text)
    }

    fn say_raw(&mut self, s: &str) -> Result<(), Cancelled> {
        self.term.write(s).map_err(|()| Cancelled)?;
        self.term.write("\n").map_err(|()| Cancelled)
    }

    /// One empty line. Every block of the screen starts with one and
    /// none ends with one, so two never follow each other.
    fn blank(&mut self) -> Result<(), Cancelled> {
        self.say_raw("")
    }

    fn ai(&mut self, text: &str) -> Result<(), Cancelled> {
        let width = self
            .term
            .width()
            .unwrap_or(pezate_render::ai::FRAME_WIDTH_DEFAULT);
        self.say_raw(&pezate_render::ai::ai_lines_text(text, width))
    }

    fn show(&mut self) -> Result<(), Cancelled> {
        Ok(())
    }

    fn waiting(&mut self, _: Lang, _: Duration) -> Result<(), Cancelled> {
        Ok(())
    }

    fn is_terminal(&mut self) -> bool {
        self.term.is_terminal()
    }

    /// Drop typed-ahead input, write `prompt`, wait until it is on the
    /// screen, then read one line. With `quiet`, wait
    /// [`QUIET_BEFORE_READ`] once it is on the screen and drop again
    /// what was typed in that time. The menu is not used: its answers
    /// were shown as a numbered list.
    fn ask(&mut self, prompt: &str, quiet: bool, _: Option<&Menu>) -> Result<String, Cancelled> {
        self.term.flush_input().map_err(|()| Cancelled)?;
        let prompt = self.wrapped(prompt);
        self.term.write(&prompt).map_err(|()| Cancelled)?;
        self.term.flush_output().map_err(|()| Cancelled)?;
        if quiet {
            self.term.wait(QUIET_BEFORE_READ);
            self.term.flush_input().map_err(|()| Cancelled)?;
        }
        match self.term.read_line() {
            Ok(Some(l)) => Ok(l),
            Ok(None) | Err(()) => Err(Cancelled),
        }
    }

    /// One `*` is shown for each character typed or pasted, and they
    /// stay on the screen after Enter; no byte of the secret is shown
    /// ([`crate::term::read_masked`]).
    fn secret(&mut self, prompt: &str, max: usize) -> Result<Secret, Cancelled> {
        let prompt = self.wrapped(prompt);
        self.term.flush_input().map_err(|()| Cancelled)?;
        match self.term.read_secret(&prompt, max) {
            Ok(Some(k)) => Ok(k),
            Ok(None) | Err(()) => Err(Cancelled),
        }
    }

    /// Each change is pezate's heading and its values, then the reason
    /// (the AI's, every line starting with the AI prefix, or pezate's
    /// own lines), then pezate's question, so the question always comes
    /// after the AI's last line. Marked or not, each change is asked on
    /// its own, with Enter alone for yes. The empty line keeps the
    /// question apart from the AI's lines; the AI's text has no empty
    /// line of its own (every run of white space in it is one space).
    fn changes(&mut self, items: &[ChangeItem]) -> Result<Vec<bool>, Cancelled> {
        let mut taken = Vec::with_capacity(items.len());
        for item in items {
            self.blank()?;
            self.say(&item.heading)?;
            self.say(&item.now)?;
            self.say(&item.proposed)?;
            if let Some(note) = &item.note {
                self.say(note)?;
            }
            match &item.reason {
                Reason::Ai(text) => self.ai(text)?,
                Reason::Own(lines) => {
                    for l in lines {
                        self.blank()?;
                        self.say(l)?;
                    }
                }
                Reason::None => {}
            }
            self.blank()?;
            taken.push(matches!(
                ask_yes_no(self, item.prompt, &[], false, None)?,
                Ok(true)
            ));
        }
        Ok(taken)
    }

    fn hand_off(&mut self) -> Result<(), Cancelled> {
        Ok(())
    }

    fn end(&mut self, lines: &[&str]) {
        if self.blank().is_err() {
            return;
        }
        for l in lines {
            if self.say(l).is_err() {
                break;
            }
        }
    }
}

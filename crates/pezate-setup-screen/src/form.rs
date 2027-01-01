// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The pages. See the crate documentation for the rules.

use std::time::Duration;

use pezate_i18n::Lang;
use pezate_term::{Device, Event, Key, Lent, Size, Term, Text, MIN_SIZE};

use crate::texts::{self as t, tr};

/// The widest a page is drawn; a wider terminal keeps the rest empty.
pub const MAX_COLS: u16 = 100;

/// The columns before the label of a choice: the cursor's mark, a
/// space, the box (`(*)` or `[x]`) and a space.
const MARK_COLS: usize = 6;

/// How long a page waits for a key before it looks whether the key
/// reader dropped input without giving a key (a line end inside text
/// that streamed in, a sequence that was too long with the rest of
/// its read). The page is then drawn again and the input dropped at
/// once, so that the next key, pressed after that, counts. A key that
/// arrives before the page looked is right behind the dropped input
/// and is not taken.
pub const DROP_LOOK: Duration = Duration::from_millis(200);

/// One piece of the text of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// A line of pezate's own: a fixed text or a translation, with
    /// values already made safe. It is broken at spaces
    /// (`pezate_i18n::wrap`).
    Own(String),
    /// A line shown character by character as it is (the exact bytes
    /// that are sent, a line of a difference): when it is wider than
    /// the page it goes on over more rows, and no character of it is
    /// dropped, not even a space.
    Exact(String),
    /// Text written by an AI model: every row of it starts with `AI> `
    /// at the left edge ([`Text::ai_lines`]).
    Ai(String),
    /// An empty row.
    Blank,
}

/// What a page shows above its choices or its field.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    /// The step's name, on the band. A text of pezate's own.
    pub step: String,
    /// The text.
    pub body: Vec<Block>,
    /// What this step decides: the first line of the help. A text of
    /// pezate's own.
    pub help: String,
}

/// One choice. Its label is a text of pezate's own; text written by an
/// AI model can only be a [`Block::Ai`] of the detail, which is drawn
/// at the left edge with its prefix, never beside the box.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// Beside the box.
    pub label: String,
    /// Under the label.
    pub detail: Vec<Block>,
}

/// The page ended without an answer: the person stopped the setup, or
/// the terminal ended or failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stopped;

/// Where a field puts what is typed. The page keeps no copy.
pub trait Sink {
    /// One more character.
    fn push(&mut self, c: char);
    /// Take the last character away.
    fn pop(&mut self);
    /// Take all of them away.
    fn clear(&mut self);
    /// What the field shows of what was typed.
    fn shown(&self) -> Shown<'_>;
}

/// What a field shows of what was typed ([`Sink::shown`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown<'a> {
    /// The text as it was typed.
    Text(&'a str),
    /// A secret: only how many characters were typed. The field shows
    /// one `*` for each; when they do not fit, as many `*` as fit and
    /// the count after them. No character of the secret reaches the
    /// page.
    Stars(usize),
}

/// A key of a page of choices that answers it without a choice (the
/// program says what it does, in the key hints).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extra {
    /// The key: a letter.
    pub key: char,
    /// Its key hint (`v Exact bytes`). A text of pezate's own.
    pub hint: String,
}

/// How a page with one choice to make was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Picked {
    /// Enter on this choice.
    Choice(usize),
    /// The page's extra key ([`Extra`]).
    Key,
}

enum Kind<'a> {
    Read,
    Radio {
        choices: &'a [Choice],
        extra: Option<&'a Extra>,
        /// The extra key was pressed.
        keyed: bool,
    },
    Checks {
        choices: &'a [Choice],
        checked: &'a mut [bool],
    },
    Field {
        sink: &'a mut dyn Sink,
        /// Why the answer before was refused: shown under the field
        /// until something is typed.
        note: Option<&'a str>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A page of the setup.
    Page,
    /// The help over a page: every key that ends a page only closes it.
    Help,
    /// The question before stopping, over a page.
    StopAsk,
    /// The question before going back ([`Form::set_back_ask`]), over a
    /// page.
    BackAsk,
    /// Drawn once and not waited on.
    Shown,
}

struct View {
    /// The first row of the text in the window.
    top: usize,
    /// The choice the cursor is on.
    cursor: usize,
    /// The last row was in a window that was drawn at this size.
    end_seen: bool,
}

impl View {
    /// Bring the rows `first..=last` (a choice, the field) into a
    /// window of `height` rows, the first row before all else.
    fn bring(&mut self, (first, last): (usize, usize), height: usize) {
        if last >= self.top + height {
            self.top = last + 1 - height;
        }
        if first < self.top {
            self.top = first;
        }
    }
}

/// The rows of a page and where each choice is among them.
struct Laid {
    rows: Vec<Text>,
    /// The first and the last row of each choice.
    spans: Vec<(usize, usize)>,
}

/// What a page looks like at the size the terminal has.
struct Geometry {
    size: Size,
    /// The columns of the frame.
    width: usize,
    /// The rows of the window on the text.
    height: usize,
    laid: Laid,
    hints: Vec<Text>,
}

enum State<D: Device> {
    Full(Box<Term<D>>),
    Lines(Lent<D>),
    Gone,
}

/// The terminal of the setup, showing pages on the full screen until it
/// is given back to the line form ([`Form::to_lines`]). Dropping it
/// gives the terminal back as pezate-term does.
pub struct Form<D: Device> {
    state: State<D>,
    lang: Lang,
    title: String,
    keep: &'static [&'static str],
    /// The choice Enter was pressed on, at the page with one choice to
    /// make that was answered last.
    picked: usize,
    /// Esc goes back one page on the pages shown from now on
    /// ([`Form::set_back`]).
    back: bool,
    /// The page shown last was left with Esc, going back
    /// ([`Form::went_back`]).
    went_back: bool,
    /// Shown above the question before stopping ([`Form::set_stop_note`]).
    stop_note: Option<String>,
    /// Asked before Esc goes back ([`Form::set_back_ask`]).
    back_ask: Option<BackAsk>,
}

/// The question asked before Esc goes back from a page where going
/// back drops something that cannot be got back ([`Form::set_back_ask`]).
/// Every text is pezate's own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackAsk {
    /// The question: what going back drops.
    pub question: String,
    /// The first choice, where the cursor starts: stay on the page.
    pub stay: String,
    /// The second choice: go back.
    pub go: String,
}

/// `s`, a text of pezate's own, as rows of at most `width` columns
/// after `indent` spaces: broken by `pezate_i18n::wrap` (which keeps
/// the phrases of `keep` whole); a word wider than a row is cut.
fn own_rows(s: &str, width: usize, indent: usize, keep: &[&str], out: &mut Vec<Text>) {
    let pad = " ".repeat(indent);
    let room = width.saturating_sub(indent).max(2);
    for line in pezate_i18n::wrap(s, room, keep) {
        for piece in cut(&line, room) {
            out.push(Text::own(&format!("{pad}{}", piece.as_str())));
        }
    }
}

/// `s` cut into rows of at most `width` columns, character by
/// character: nothing is dropped and nothing is added.
fn cut(s: &str, width: usize) -> Vec<Text> {
    let safe = Text::own(s);
    let width = width.max(2);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut used = 0;
    for c in safe.as_str().chars() {
        let w = pezate_i18n::width(c.encode_utf8(&mut [0; 4]));
        if used + w > width {
            out.push(Text::own(&std::mem::take(&mut cur)));
            used = 0;
        }
        cur.push(c);
        used += w;
    }
    out.push(Text::own(&cur));
    out
}

fn block_rows(b: &Block, width: usize, indent: usize, keep: &[&str], out: &mut Vec<Text>) {
    match b {
        Block::Own(s) => own_rows(s, width, indent, keep, out),
        Block::Exact(s) => {
            let pad = " ".repeat(indent);
            for piece in cut(s, width.saturating_sub(indent)) {
                out.push(Text::own(&format!("{pad}{}", piece.as_str())));
            }
        }
        // Never indented: the prefix is at the left edge of every row.
        Block::Ai(s) => out.extend(Text::ai_lines(s, width)),
        Block::Blank => out.push(Text::own("")),
    }
}

/// Overwrite a paste before it is freed: it may be a secret, and no
/// copy of it stays here.
fn wipe(text: String) {
    let mut bytes = text.into_bytes();
    bytes.fill(0);
    std::hint::black_box(&mut bytes);
}

/// `+----+`, with `mark` near its right end when there is one.
fn border(width: usize, mark: Option<char>) -> Text {
    let line = match mark {
        Some(m) => format!("+{} {m} -+", "-".repeat(width.saturating_sub(6))),
        None => format!("+{}+", "-".repeat(width.saturating_sub(2))),
    };
    Text::own(&line)
}

/// The row of a secret field of `cols` columns for `n` characters:
/// one `*` for each, or, when they do not fit, `*` up to the end of
/// the field with the count after them. It is made from the count
/// only.
pub(crate) fn stars(lang: Lang, n: usize, cols: usize) -> String {
    if n <= cols {
        return "*".repeat(n);
    }
    let count = format!(
        " {}",
        pezate_i18n::subst(tr(lang, t::FIELD_COUNT), &[("n", &n.to_string())])
    );
    let room = cols.saturating_sub(pezate_i18n::width(&count));
    format!("{}{count}", "*".repeat(room))
}

/// `| text    |`.
fn boxed(width: usize, text: &Text) -> Text {
    let pad = width.saturating_sub(4).saturating_sub(text.cols());
    Text::own(&format!("| {}{} |", text.as_str(), " ".repeat(pad)))
}

impl<D: Device> Form<D> {
    /// Begin the full-screen mode on `dev`. `title` is shown at the
    /// left of every band, `lang` is the language of the key hints and
    /// the help, and the phrases of `keep` are never broken over two
    /// rows. On an error the terminal is left as it was.
    pub fn enter(
        dev: D,
        lang: Lang,
        title: &str,
        keep: &'static [&'static str],
    ) -> std::io::Result<Form<D>> {
        Ok(Form {
            state: State::Full(Box::new(Term::enter(dev)?)),
            lang,
            title: title.to_string(),
            keep,
            picked: 0,
            back: false,
            went_back: false,
            stop_note: None,
            back_ask: None,
        })
    }

    /// Let Esc go back one page (`true`), or open the question before
    /// stopping as on every other page (`false`, the default), on the
    /// pages shown from now on. A page left by going back ends with
    /// [`Stopped`], and [`Form::went_back`] then tells it apart from a
    /// stop. The key hints follow: `Esc Back` is shown only where Esc
    /// goes back. Only a lone Esc goes back: the key reader tells it
    /// from a sequence that starts with ESC (an arrow, a function key)
    /// by a short wait, and an Esc that came with dropped input is not
    /// taken. Ctrl-C and its kin still open the question before
    /// stopping; in the help and at that question Esc closes them as
    /// before; and while the terminal is too small Esc does nothing.
    pub fn set_back(&mut self, on: bool) {
        self.back = on;
    }

    /// Whether the page shown last ended because Esc went back. Asking
    /// clears it.
    pub fn went_back(&mut self) -> bool {
        std::mem::take(&mut self.went_back)
    }

    /// A line of pezate's own shown above the question before stopping
    /// (why there is no way back from here), or none.
    pub fn set_stop_note(&mut self, note: Option<String>) {
        self.stop_note = note;
    }

    /// A question asked once before Esc goes back from the pages shown
    /// from now on where going back is on ([`Form::set_back`]), or none
    /// (Esc goes back at once, the default). It has the form of the
    /// question before stopping: a page over the page, whose first
    /// choice, where the cursor starts, stays on the page (nothing is
    /// lost on that side). Staying, or Esc at the question, leaves the
    /// page as it was: its boxes, its cursor and its window. Ctrl-C and
    /// its kin at the question open the question before stopping.
    pub fn set_back_ask(&mut self, ask: Option<BackAsk>) {
        self.back_ask = ask;
    }

    /// Whether the pages are on the full screen (not given back yet).
    pub fn is_full(&self) -> bool {
        matches!(self.state, State::Full(_))
    }

    fn rows_of(&self, page: &Page, kind: &Kind<'_>, view: &View, width: usize) -> Laid {
        let mut rows = Vec::new();
        let mut spans = Vec::new();
        for b in &page.body {
            block_rows(b, width, 0, self.keep, &mut rows);
        }
        let mut choice = |n: usize, mark: &str, c: &Choice, rows: &mut Vec<Text>| {
            if !rows.is_empty() {
                rows.push(Text::own(""));
            }
            let first = rows.len();
            let cursor = if view.cursor == n { '>' } else { ' ' };
            let mut label = Vec::new();
            own_rows(&c.label, width - MARK_COLS, 0, self.keep, &mut label);
            for (i, l) in label.iter().enumerate() {
                let head = if i == 0 {
                    format!("{cursor} {mark} ")
                } else {
                    " ".repeat(MARK_COLS)
                };
                rows.push(Text::own(&format!("{head}{}", l.as_str())));
            }
            for b in &c.detail {
                block_rows(b, width, MARK_COLS, self.keep, rows);
            }
            spans.push((first, rows.len() - 1));
        };
        match kind {
            Kind::Read => {}
            // The marked choice is the one the cursor is on.
            Kind::Radio { choices, .. } => {
                for (n, c) in choices.iter().enumerate() {
                    let mark = if view.cursor == n { "(*)" } else { "( )" };
                    choice(n, mark, c, &mut rows);
                }
            }
            Kind::Checks { choices, checked } => {
                for (n, c) in choices.iter().enumerate() {
                    let on = checked.get(n).copied().unwrap_or(false);
                    choice(n, if on { "[x]" } else { "[ ]" }, c, &mut rows);
                }
            }
            Kind::Field { sink, note } => {
                if !rows.is_empty() {
                    rows.push(Text::own(""));
                }
                match sink.shown() {
                    Shown::Text(typed) => {
                        // What the person typed is text from outside:
                        // escaped, and never a row without the field's
                        // mark or indent.
                        let typed = Text::free(typed);
                        for (i, l) in typed.wrap(width - 2).iter().enumerate() {
                            let head = if i == 0 { "> " } else { "  " };
                            rows.push(Text::own(&format!("{head}{}", l.as_str())));
                        }
                    }
                    Shown::Stars(n) => {
                        let stars = stars(self.lang, n, width - 2);
                        rows.push(Text::own(&format!("> {stars}")));
                    }
                }
                spans.push((rows.len() - 1, rows.len() - 1));
                if let Some(note) = note {
                    let mut why = Vec::new();
                    own_rows(note, width - 2, 0, self.keep, &mut why);
                    for (i, l) in why.iter().enumerate() {
                        let head = if i == 0 { "! " } else { "  " };
                        rows.push(Text::own(&format!("{head}{}", l.as_str())));
                    }
                }
            }
        }
        Laid { rows, spans }
    }

    /// The page at the terminal's size; `None` when the terminal is
    /// too small or does not tell its size.
    fn geometry(
        &self,
        size: Option<Size>,
        page: &Page,
        kind: &Kind<'_>,
        view: &View,
        hints: &str,
    ) -> Option<Geometry> {
        let size = size.filter(|s| s.cols >= MIN_SIZE.cols && s.rows >= MIN_SIZE.rows)?;
        let width = usize::from(size.cols.min(MAX_COLS));
        let inner = width - 4;
        let mut hint_rows = Vec::new();
        own_rows(hints, inner, 0, self.keep, &mut hint_rows);
        // The band (3 rows), the border under the text and the one
        // under the hints.
        let height = usize::from(size.rows).checked_sub(5 + hint_rows.len())?;
        if height < 3 {
            return None;
        }
        Some(Geometry {
            size,
            width,
            height,
            laid: self.rows_of(page, kind, view, inner),
            hints: hint_rows,
        })
    }

    /// Draw the page; the window's top is first brought into range,
    /// and the end counts as shown when the last row is in the window.
    fn draw(
        &mut self,
        page: &Page,
        kind: &Kind<'_>,
        view: &mut View,
        g: &Geometry,
    ) -> Result<(), Stopped> {
        let n = g.laid.rows.len();
        let max_top = n.saturating_sub(g.height);
        view.top = view.top.min(max_top);
        if view.top + g.height >= n {
            view.end_seen = true;
        }
        let w = g.width;
        let inner = w - 4;
        let mut rows = Vec::with_capacity(usize::from(g.size.rows));
        rows.push(border(w, None));
        let title = Text::own(&self.title);
        let step = Text::own(&page.step);
        let band = if title.cols() + 2 + step.cols() <= inner {
            let pad = inner - title.cols() - step.cols();
            Text::own(&format!(
                "{}{}{}",
                title.as_str(),
                " ".repeat(pad),
                step.as_str()
            ))
        } else {
            cut(step.as_str(), inner).swap_remove(0)
        };
        rows.push(boxed(w, &band));
        rows.push(border(w, (view.top > 0).then_some('^')));
        let blank = Text::own("");
        for i in 0..g.height {
            rows.push(boxed(w, g.laid.rows.get(view.top + i).unwrap_or(&blank)));
        }
        rows.push(border(w, (view.top < max_top).then_some('v')));
        for h in &g.hints {
            rows.push(boxed(w, h));
        }
        rows.push(border(w, None));
        // The cursor is put on the choice it marks, or at the end of
        // the field, when that row is in the window.
        let at = match kind {
            Kind::Radio { .. } | Kind::Checks { .. } => {
                g.laid.spans.get(view.cursor).map(|(first, _)| (*first, 2))
            }
            Kind::Field { .. } => {
                let row = g.laid.spans.last().map_or(0, |(_, last)| *last);
                let last = g.laid.rows.get(row).map_or(0, Text::cols);
                Some((row, 2 + last.min(inner.saturating_sub(1))))
            }
            Kind::Read => None,
        };
        let cursor = at
            .filter(|(row, _)| *row >= view.top && *row < view.top + g.height)
            .and_then(|(row, col)| {
                Some((
                    u16::try_from(3 + row - view.top).ok()?,
                    u16::try_from(col).ok()?,
                ))
            });
        let State::Full(term) = &mut self.state else {
            return Err(Stopped);
        };
        term.paint(&rows, cursor).map_err(|_| Stopped)
    }

    /// Only the notice, on the middle row.
    fn draw_too_small(&mut self) -> Result<(), Stopped> {
        let State::Full(term) = &mut self.state else {
            return Err(Stopped);
        };
        let Some(size) = term.size() else {
            return Ok(());
        };
        let mut notice = Vec::new();
        own_rows(
            tr(self.lang, t::TOO_SMALL),
            usize::from(size.cols),
            0,
            self.keep,
            &mut notice,
        );
        let above = usize::from(size.rows).saturating_sub(notice.len()) / 2;
        let mut rows = vec![Text::own(""); above];
        rows.extend(notice);
        // A terminal too small even for the notice shows nothing.
        let _ = term.paint(&rows, None);
        Ok(())
    }

    fn size(&self) -> Option<Size> {
        match &self.state {
            State::Full(term) => term.size(),
            _ => None,
        }
    }

    /// How many sequences, characters and pastes the key reader
    /// dropped so far.
    fn dropped(&self) -> u64 {
        match &self.state {
            State::Full(term) => term.dropped(),
            _ => 0,
        }
    }

    /// The next event, or `Event::Timeout` after [`DROP_LOOK`].
    fn next(&mut self) -> Result<Event, Stopped> {
        let State::Full(term) = &mut self.state else {
            return Err(Stopped);
        };
        match term.next_event(Some(DROP_LOOK)) {
            Ok(Event::Closed) | Err(_) => Err(Stopped),
            Ok(e) => Ok(e),
        }
    }

    /// Drop what was typed so far, with what the key reader held of
    /// it (`Term::discard_input`). Call it after a secret was typed.
    pub fn forget(&mut self) {
        if let State::Full(term) = &mut self.state {
            let _ = term.discard_input();
        }
    }

    /// Show a page and take keys until it is answered.
    ///
    /// What was typed before the page was shown is dropped, and again
    /// after every change of the size and whenever the key reader
    /// dropped input: the page is drawn again and the input dropped,
    /// and a key that came with the dropped input (in the same read,
    /// or before the page was drawn again, at most [`DROP_LOOK`]
    /// later) is not taken. The first key pressed after that counts.
    /// One key is taken even right behind dropped input: Ctrl-C and
    /// its kin at a page of the setup, which only open the question
    /// before stopping.
    ///
    /// Enter and Space act only once the last row of the page was in
    /// the window at the size the terminal has; until then they
    /// scroll. And they act only on what is in the window: while the
    /// row of the cursor (or of the field) is outside it, they bring
    /// that row into the window and do nothing else. While the
    /// terminal is too small nothing is taken but the keys that stop.
    /// On a page with boxes, End, PageDown and an Enter that scrolls
    /// take the cursor to the last choice whose first row is in the
    /// window they moved to (Space does not); with one choice to make
    /// the cursor stays where it is.
    ///
    /// `start` is the choice the cursor starts on, and goes back to
    /// when the question before stopping was answered with going on.
    fn run(
        &mut self,
        page: &Page,
        kind: &mut Kind<'_>,
        mode: Mode,
        start: usize,
    ) -> Result<(), Stopped> {
        let field = matches!(kind, Kind::Field { .. });
        let start_top = if field || mode == Mode::Shown {
            usize::MAX
        } else {
            0
        };
        let mut view = View {
            top: start_top,
            cursor: start,
            end_seen: false,
        };
        let mut fresh = true;
        let mut dropped = self.dropped();
        // Esc goes back from this page (not from the help or the
        // question before stopping over it).
        let back = self.back && mode == Mode::Page;
        self.went_back = false;
        loop {
            let mut hints = match (mode, &*kind) {
                (Mode::Shown, _) => "",
                (Mode::Help, _) => tr(self.lang, t::KEYS_HELP),
                (_, Kind::Read) => tr(self.lang, t::KEYS_READ),
                (_, Kind::Field { .. }) if back => tr(self.lang, t::KEYS_FIELD_BACK),
                (_, Kind::Field { .. }) => tr(self.lang, t::KEYS_FIELD),
                (_, Kind::Radio { .. }) if back => tr(self.lang, t::KEYS_RADIO_BACK),
                (_, Kind::Radio { .. }) => tr(self.lang, t::KEYS_RADIO),
                (_, Kind::Checks { .. }) if back => tr(self.lang, t::KEYS_CHECKS_BACK),
                (_, Kind::Checks { .. }) => tr(self.lang, t::KEYS_CHECKS),
            }
            .to_string();
            if let Kind::Radio {
                extra: Some(extra), ..
            } = &*kind
            {
                hints = format!("{hints}  {}", extra.hint);
            }
            let g = self.geometry(self.size(), page, kind, &view, &hints);
            match &g {
                Some(g) => self.draw(page, kind, &mut view, g)?,
                None => self.draw_too_small()?,
            }
            if mode == Mode::Shown {
                return Ok(());
            }
            if fresh {
                fresh = false;
                if let State::Full(term) = &mut self.state {
                    term.discard_input().map_err(|_| Stopped)?;
                }
            }
            // Wait for an event, and look every `DROP_LOOK` whether
            // the reader dropped input without giving one.
            let event = loop {
                let event = self.next()?;
                if event != Event::Timeout || self.dropped() != dropped {
                    break event;
                }
            };
            let ctrl_stop = matches!(event, Event::Key(Key::Ctrl('c' | 'd' | 'z' | '\\')));
            let stop_key = ctrl_stop || matches!(event, Event::Key(Key::Esc));
            // The reader dropped something since the page last looked
            // (a sequence it does not know or one too long, a reply of
            // the terminal, a line end inside text): what came in is
            // not what a person typed at this page. A key that came
            // with it is not taken; the page is drawn again and the
            // input dropped, as when the page was first shown, and the
            // key pressed after that counts.
            let now = self.dropped();
            if now != dropped {
                dropped = now;
                // A change of the size starts the page again below.
                if !matches!(event, Event::Resize(_)) {
                    fresh = true;
                    // Stopping is never kept from the person: Ctrl-C
                    // and its kin still open the question before
                    // stopping, which drops the input before it takes
                    // an answer and starts on going on. Not Esc, which
                    // a sequence cut short can leave behind.
                    if !(ctrl_stop && mode == Mode::Page && g.is_some()) {
                        if let Event::Paste(text) = event {
                            wipe(text);
                        }
                        continue;
                    }
                }
            }
            let key = match event {
                Event::Resize(_) => {
                    // Nobody answers from a page that was cut or laid
                    // out again under them.
                    view.top = start_top;
                    view.end_seen = false;
                    fresh = true;
                    continue;
                }
                Event::Timeout | Event::Closed => continue,
                Event::Paste(mut text) => {
                    if let (Some(_), Kind::Field { sink, note }) = (&g, &mut *kind) {
                        text.chars().for_each(|c| sink.push(c));
                        *note = None;
                    }
                    wipe(std::mem::take(&mut text));
                    // A paste that was not taken is input dropped too.
                    fresh = !field;
                    continue;
                }
                Event::Key(k) => k,
            };
            let Some(g) = g else {
                // Too small to ask the question before stopping. Esc
                // does not go back from a page that is not seen.
                match mode {
                    _ if !stop_key => continue,
                    Mode::Page if back && !ctrl_stop => continue,
                    Mode::Help => return Ok(()),
                    // Staying, as Esc at the question does.
                    Mode::BackAsk if !ctrl_stop => return Ok(()),
                    _ => return Err(Stopped),
                }
            };
            match mode {
                // In the help every key that stops only closes it.
                Mode::Help if stop_key || matches!(key, Key::F(1) | Key::Char('?')) => {
                    return Ok(());
                }
                // At the question before stopping, Esc closes it (the
                // answer is the first choice, going on); the other
                // keys that stop, pressed again, stop.
                Mode::StopAsk if ctrl_stop => return Err(Stopped),
                Mode::StopAsk if stop_key => return Ok(()),
                // At the question before going back, Esc closes it
                // (staying); Ctrl-C and its kin open the question
                // before stopping over it, and going on comes back to
                // the question.
                Mode::BackAsk if ctrl_stop => {
                    self.ask_stop()?;
                    fresh = true;
                    dropped = self.dropped();
                    continue;
                }
                Mode::BackAsk if stop_key => return Ok(()),
                // A lone Esc (the key reader waited to tell it from a
                // sequence, and it did not come with dropped input):
                // one page back, after the question when there is one.
                // Nothing of this page is answered.
                Mode::Page if back && key == Key::Esc => {
                    if let Some(ask) = self.back_ask.clone() {
                        if !self.ask_back(&ask)? {
                            // Staying: the page as it was, its boxes,
                            // cursor and window; the Enter that
                            // answered the question is not a key of
                            // this page.
                            fresh = true;
                            dropped = self.dropped();
                            continue;
                        }
                    }
                    self.went_back = true;
                    return Err(Stopped);
                }
                Mode::Page if stop_key => {
                    self.ask_stop()?;
                    // Going on: the Enter that answered the question
                    // is not a key of this page, and the page starts
                    // again where it started.
                    view.cursor = start;
                    view.top = start_top;
                    view.end_seen = false;
                    fresh = true;
                    dropped = self.dropped();
                    continue;
                }
                _ => {}
            }
            let max_top = g.laid.rows.len().saturating_sub(g.height);
            let page_down = |view: &mut View| view.top = (view.top + g.height).min(max_top);
            let choosing = matches!(kind, Kind::Radio { .. } | Kind::Checks { .. });
            // What Enter and Space act on (the choice the cursor is
            // on, or the field), when its first row is not in the
            // window: nobody answers with a row they do not see.
            let unseen = match kind {
                Kind::Radio { .. } | Kind::Checks { .. } => g.laid.spans.get(view.cursor),
                Kind::Field { .. } => g.laid.spans.last(),
                Kind::Read => None,
            }
            .copied()
            .filter(|(first, _)| *first < view.top || *first >= view.top + g.height);
            // The window before the key, to see below whether End,
            // PageDown or an Enter that scrolls moved it.
            let top_before = view.top;
            let mut follow = false;
            match key {
                Key::F(1) if mode == Mode::Page => self.help(page)?,
                Key::Char('?') if !field && mode == Mode::Page => self.help(page)?,
                Key::PageDown => {
                    page_down(&mut view);
                    follow = true;
                }
                Key::PageUp => view.top = view.top.saturating_sub(g.height),
                Key::Home if !field => view.top = 0,
                Key::End if !field => {
                    view.top = max_top;
                    follow = true;
                }
                Key::Up | Key::Down => {
                    let down = key == Key::Down;
                    let count = if choosing { g.laid.spans.len() } else { 0 };
                    let to = if down {
                        Some(view.cursor + 1).filter(|n| *n < count)
                    } else {
                        view.cursor.checked_sub(1).filter(|_| count > 0)
                    };
                    match to.and_then(|n| Some((n, *g.laid.spans.get(n)?))) {
                        Some((n, span)) => {
                            view.cursor = n;
                            view.bring(span, g.height);
                        }
                        None if down => view.top = (view.top + 1).min(max_top),
                        None => view.top = view.top.saturating_sub(1),
                    }
                }
                Key::Enter if !view.end_seen => {
                    page_down(&mut view);
                    follow = true;
                }
                Key::Char(' ') if !field && !view.end_seen => page_down(&mut view),
                // Only shown: nothing is chosen, checked or answered.
                Key::Enter | Key::Char(' ')
                    if unseen.is_some() && (key == Key::Enter || !field) =>
                {
                    if let Some(span) = unseen {
                        view.bring(span, g.height);
                    }
                }
                Key::Enter => {
                    if let Kind::Radio { .. } = kind {
                        // The answer: the choice the cursor is on.
                        self.picked = view.cursor;
                    }
                    return Ok(());
                }
                // Space checks and unchecks; with one choice to make
                // it does nothing (the mark is where the cursor is).
                Key::Char(' ') if !field => {
                    if let Kind::Checks { checked, .. } = kind {
                        if let Some(c) = checked.get_mut(view.cursor) {
                            *c = !*c;
                        }
                    }
                }
                other => match kind {
                    Kind::Field { sink, note } => {
                        match other {
                            Key::Char(c) => sink.push(c),
                            Key::Backspace => sink.pop(),
                            Key::Ctrl('u') => sink.clear(),
                            _ => continue,
                        }
                        *note = None;
                    }
                    Kind::Radio {
                        extra: Some(extra),
                        keyed,
                        ..
                    } if other == Key::Char(extra.key) => {
                        *keyed = true;
                        return Ok(());
                    }
                    _ => {}
                },
            }
            // On a page with boxes, a window moved toward the end by
            // End, PageDown or Enter takes the cursor along: to the
            // last choice whose first row is in the window, so that
            // the next Enter acts on a row that is seen instead of
            // only showing the row the cursor was left on. Nothing is
            // checked or unchecked by it. Not with one choice to make,
            // where the cursor's row is the choice and only Up and
            // Down change it; and not for Space, which must not reach
            // a box it then checks.
            if follow && view.top != top_before && matches!(kind, Kind::Checks { .. }) {
                let seen = g
                    .laid
                    .spans
                    .iter()
                    .rposition(|(first, _)| *first >= view.top && *first < view.top + g.height);
                if let Some(n) = seen {
                    view.cursor = n;
                }
            }
        }
    }

    /// The one question before the setup stops, as a page over the
    /// page that was open: going on is the first choice and where the
    /// cursor starts (stopping writes and sends nothing, so this is
    /// the side on which nothing is lost). `Ok` to go on.
    fn ask_stop(&mut self) -> Result<(), Stopped> {
        let mut body = Vec::new();
        if let Some(note) = &self.stop_note {
            body.push(Block::Own(note.clone()));
            body.push(Block::Blank);
        }
        body.push(Block::Own(tr(self.lang, t::STOP_QUESTION).to_string()));
        let page = Page {
            step: String::new(),
            body,
            help: String::new(),
        };
        let choices = [
            Choice {
                label: tr(self.lang, t::STOP_KEEP).to_string(),
                detail: Vec::new(),
            },
            Choice {
                label: tr(self.lang, t::STOP_STOP).to_string(),
                detail: Vec::new(),
            },
        ];
        let mut kind = Kind::Radio {
            choices: &choices,
            extra: None,
            keyed: false,
        };
        self.picked = 0;
        self.run(&page, &mut kind, Mode::StopAsk, 0)?;
        if self.picked == 0 {
            Ok(())
        } else {
            Err(Stopped)
        }
    }

    /// The question before going back, as a page over the page that
    /// was open: staying is the first choice and where the cursor
    /// starts. `Ok(true)` to go back.
    fn ask_back(&mut self, ask: &BackAsk) -> Result<bool, Stopped> {
        let page = Page {
            step: String::new(),
            body: vec![Block::Own(ask.question.clone())],
            help: String::new(),
        };
        let choices = [
            Choice {
                label: ask.stay.clone(),
                detail: Vec::new(),
            },
            Choice {
                label: ask.go.clone(),
                detail: Vec::new(),
            },
        ];
        let mut kind = Kind::Radio {
            choices: &choices,
            extra: None,
            keyed: false,
        };
        self.picked = 0;
        self.run(&page, &mut kind, Mode::BackAsk, 0)?;
        Ok(std::mem::take(&mut self.picked) == 1)
    }

    fn help(&mut self, page: &Page) -> Result<(), Stopped> {
        let mut body = Vec::new();
        if !page.help.is_empty() {
            body.push(Block::Own(page.help.clone()));
        }
        for line in t::HELP {
            if !body.is_empty() {
                body.push(Block::Blank);
            }
            body.push(Block::Own(tr(self.lang, line).to_string()));
        }
        let help = Page {
            step: tr(self.lang, t::HELP_TITLE).to_string(),
            body,
            help: String::new(),
        };
        self.run(&help, &mut Kind::Read, Mode::Help, 0)
    }

    /// A page with one choice to make. The marked choice is the one
    /// the cursor is on: Up and Down move both, and Enter answers with
    /// it. The cursor starts on `start`, which the program sets to the
    /// side on which nothing is sent or written. With `extra`, that
    /// key answers the page without a choice.
    pub fn radio(
        &mut self,
        page: &Page,
        choices: &[Choice],
        start: usize,
        extra: Option<&Extra>,
    ) -> Result<Picked, Stopped> {
        let start = start.min(choices.len().saturating_sub(1));
        let mut kind = Kind::Radio {
            choices,
            extra,
            keyed: false,
        };
        self.picked = start;
        self.run(page, &mut kind, Mode::Page, start)?;
        match kind {
            Kind::Radio { keyed: true, .. } => Ok(Picked::Key),
            _ => Ok(Picked::Choice(self.picked)),
        }
    }

    /// A page with a box to check for each choice: Space checks and
    /// unchecks the one under the cursor, Enter answers with `checked`
    /// as it is then.
    pub fn checks(
        &mut self,
        page: &Page,
        choices: &[Choice],
        checked: &mut [bool],
    ) -> Result<(), Stopped> {
        self.run(page, &mut Kind::Checks { choices, checked }, Mode::Page, 0)
    }

    /// A page with a field: what is typed or pasted goes to `sink`
    /// until Enter. A paste never ends the field, whatever it holds.
    /// `note` (why the answer before was refused) is shown under the
    /// field after `! ` until something is typed.
    pub fn field(
        &mut self,
        page: &Page,
        sink: &mut dyn Sink,
        note: Option<&str>,
    ) -> Result<(), Stopped> {
        self.run(page, &mut Kind::Field { sink, note }, Mode::Page, 0)
    }

    /// A page that is only read: Enter goes on.
    pub fn read(&mut self, page: &Page) -> Result<(), Stopped> {
        self.run(page, &mut Kind::Read, Mode::Page, 0)
    }

    /// Draw a page, its end in the window, and come back at once: for
    /// the time the program itself works. No key is read.
    pub fn show(&mut self, page: &Page) -> Result<(), Stopped> {
        self.run(page, &mut Kind::Read, Mode::Shown, 0)
    }

    /// While the program works and a page is shown ([`Form::show`]):
    /// take the keys that came in without waiting. A key that stops
    /// (Ctrl-C and its kin) stops at once, with no question; every
    /// other key is dropped, Esc too (it does nothing here: an Esc
    /// meant to go back must not end the setup).
    pub fn poll_stop(&mut self) -> Result<(), Stopped> {
        // More events than one read can hold are left for the next
        // call.
        for _ in 0..256 {
            let State::Full(term) = &mut self.state else {
                return Err(Stopped);
            };
            match term.next_event(Some(std::time::Duration::ZERO)) {
                Ok(Event::Timeout) => return Ok(()),
                Ok(Event::Key(Key::Ctrl('c' | 'd' | 'z' | '\\'))) | Ok(Event::Closed) | Err(_) => {
                    return Err(Stopped)
                }
                Ok(_) => {}
            }
        }
        Ok(())
    }

    /// Give the terminal back to the line form, for good: the pages
    /// are gone from the screen and what was there before is back.
    /// Nothing happens when it was given back already.
    pub fn to_lines(&mut self) -> Result<(), Stopped> {
        match std::mem::replace(&mut self.state, State::Gone) {
            State::Full(term) => {
                self.state = State::Lines((*term).hand_back().map_err(|_| Stopped)?);
                Ok(())
            }
            State::Lines(lent) => {
                self.state = State::Lines(lent);
                Ok(())
            }
            State::Gone => Err(Stopped),
        }
    }

    /// In line form: write the blocks, each of pezate's own lines
    /// broken as the line form breaks it (`pezate_i18n::WRAP_WIDTH`).
    /// Nothing is written while the pages are on the full screen.
    pub fn write(&mut self, blocks: &[Block]) -> Result<(), Stopped> {
        let State::Lines(lent) = &mut self.state else {
            return Err(Stopped);
        };
        for b in blocks {
            let mut rows = Vec::new();
            match b {
                Block::Own(s) => {
                    for l in pezate_i18n::wrap(s, pezate_i18n::WRAP_WIDTH, self.keep) {
                        rows.push(Text::own(&l));
                    }
                }
                Block::Exact(s) => rows.push(Text::own(s)),
                Block::Ai(s) => rows.extend(Text::ai_lines(s, usize::from(MIN_SIZE.cols))),
                Block::Blank => rows.push(Text::own("")),
            }
            for r in &rows {
                lent.write_line(r).map_err(|_| Stopped)?;
            }
        }
        Ok(())
    }
}

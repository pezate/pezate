// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The paging state of a review: which lines are in the window, and
//! whether the last line was shown.
//!
//! [`layout`] turns the rows of a [`Review`] into the lines of a screen
//! `width` columns wide. Nothing is cut: a row longer than the width goes
//! on over as many lines as it needs, so text placed at the end of a long
//! row cannot be hidden.
//!
//! - A row of text written by an AI model ([`RowKind::Ai`]) has the AI
//!   line prefix at the start of **every** line it takes, the first and
//!   each continuation.
//! - A continuation of any other row starts with the row's own indent and
//!   then [`CONTINUATION_MARK`], so the wrapped tail of a long line cannot
//!   pose as a line of its own.
//! - The mark is put there by [`layout`] alone. A row whose own text
//!   starts with the mark (after its indent) is drawn with a backslash
//!   before it, [`OWN_MARK_ESCAPE`], so a row of a file or of a diff
//!   cannot pose as the wrapped tail of the row above it: a line that
//!   starts with the mark is always a continuation.
//! - No line of a row that is not AI text starts with the AI line prefix.
//!
//! [`Reader`] is the window over those lines. It touches no terminal: the
//! code that draws tells it what it did. After drawing the window it
//! calls [`Reader::drawn`]; when that window held the last line, the
//! reader can give a [`ReadToEnd`] for the review. A key or a paste that
//! arrives before the end was on the screen therefore finds none. Jumping
//! to the end counts: the mark says that the end of what is confirmed was
//! shown, not that every page was looked at.
//!
//! A change of the size lays the lines out again, goes back to the top
//! and drops the mark: nobody confirms from a screen that was cut or
//! reflowed under them.
//!
//! The lines are laid out for a width within
//! `pezate_render::ai::FRAME_WIDTH_RANGE`. While the width the reader was
//! given is outside that range, nothing counts as shown and there is no
//! mark: on a narrower terminal the terminal itself would break the
//! lines, and the tail of a line of AI text would show without the AI
//! line prefix. ([`Reader::width_in_range`]; the drawing code shows a
//! notice instead of the window then.)
//!
//! This crate is linked by the programs that draw. A program that runs as
//! root links only the types and frames of `pezate-review`.

use pezate_render::ai::{AI_LINE_PREFIX, FRAME_WIDTH_RANGE};
use pezate_review::{ReadToEnd, Review, Row, RowKind};

/// What a continuation line of a row that is not AI text starts with,
/// after the indent of its row.
pub const CONTINUATION_MARK: &str = "~ ";

/// What is drawn before the text of a row that is not AI text when that
/// text itself starts with [`CONTINUATION_MARK`], after its indent. A row
/// that starts with backslashes and then the mark gets one backslash
/// more, so two different rows are never drawn the same.
pub const OWN_MARK_ESCAPE: char = '\\';

/// One line of the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    row: usize,
    kind: RowKind,
    continued: bool,
    text: String,
}

impl Line {
    /// The index of the row this line belongs to.
    pub fn row(&self) -> usize {
        self.row
    }

    /// The kind of that row. The drawing code picks colours and
    /// attributes from this alone.
    pub fn kind(&self) -> RowKind {
        self.kind
    }

    /// Whether this line continues a row that began on an earlier line.
    pub fn continued(&self) -> bool {
        self.continued
    }

    /// The text to draw, whole: the AI line prefix or the continuation
    /// mark is already part of it.
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// The columns a character may take, counted on the safe side as
/// `pezate_render::ai` does: 1 for printable ASCII, 2 for anything else.
/// A narrower character only leaves the line shorter than the screen.
fn columns(c: char) -> usize {
    if (' '..='~').contains(&c) {
        1
    } else {
        2
    }
}

fn clamp_width(width: usize) -> usize {
    width.clamp(*FRAME_WIDTH_RANGE.start(), *FRAME_WIDTH_RANGE.end())
}

/// A translation of a fixed line or of a template, or `None` to keep the
/// English text of the row.
pub type Texts<'a> = &'a dyn Fn(&str) -> Option<String>;

fn any_unsafe(s: &str) -> bool {
    s.chars().any(pezate_render::is_unsafe)
}

/// Put each value in the place of its `{name}`, in one pass: a value is
/// copied through `pezate_render::ident` and never read again for
/// placeholders.
fn fill(template: &str, values: &[(String, String)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let found = after.find('}').and_then(|end| {
            let name = &after[..end];
            values
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| (v, end))
        });
        match found {
            Some((v, end)) => {
                out.push_str(&pezate_render::ident(v));
                rest = &after[end + 1..];
            }
            None => {
                out.push('{');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A translation is used only when it could have been the row itself: no
/// unsafe character, no AI line prefix at its start, and every value of
/// the row placed exactly once. Otherwise the English text stays.
fn translated(row: &Row, texts: Option<Texts<'_>>) -> Option<String> {
    let t = texts?(row.text())?;
    if any_unsafe(&t) || t.starts_with(AI_LINE_PREFIX) {
        return None;
    }
    let placed = row
        .values()
        .iter()
        .all(|(name, _)| t.matches(&format!("{{{name}}}")).count() == 1);
    placed.then_some(t)
}

/// The text of a row before it is wrapped.
fn shown_text(row: &Row, texts: Option<Texts<'_>>) -> String {
    match row.kind() {
        RowKind::Fixed => translated(row, texts).unwrap_or_else(|| row.text().to_string()),
        RowKind::Value => {
            let template = translated(row, texts).unwrap_or_else(|| row.text().to_string());
            fill(&template, row.values())
        }
        RowKind::Data | RowKind::Ai | RowKind::Shown => row.text().to_string(),
    }
}

/// Break `text` over lines of at most `width` columns. The first line
/// starts with `first`, each later one with `next`. Every character is
/// kept, in order.
fn wrap(text: &str, first: &str, next: &str, width: usize) -> Vec<String> {
    let cols = |s: &str| s.chars().map(columns).sum::<usize>();
    let mut lines = Vec::new();
    let mut cur = String::from(first);
    let mut used = cols(first);
    let mut empty = true;
    for ch in text.chars() {
        let w = columns(ch);
        if used + w > width && !empty {
            lines.push(std::mem::replace(&mut cur, String::from(next)));
            used = cols(next);
        }
        cur.push(ch);
        used += w;
        empty = false;
    }
    lines.push(cur);
    lines
}

/// The text of a row that is not AI text, with [`OWN_MARK_ESCAPE`] put
/// in when the text itself would read as a continuation line: after its
/// leading white space it starts with [`CONTINUATION_MARK`], or with
/// backslashes and then the mark.
fn own_mark_escaped(mut text: String) -> String {
    let lead = text.len() - text.trim_start().len();
    let body = &text[lead..];
    let unescaped = body.trim_start_matches(OWN_MARK_ESCAPE);
    if unescaped.starts_with(CONTINUATION_MARK) {
        text.insert(lead, OWN_MARK_ESCAPE);
    }
    text
}

fn row_lines(index: usize, row: &Row, width: usize, texts: Option<Texts<'_>>) -> Vec<Line> {
    let text = shown_text(row, texts);
    let text = if row.kind() == RowKind::Ai {
        text
    } else {
        own_mark_escaped(text)
    };
    let wrapped = if row.kind() == RowKind::Ai {
        wrap(&text, AI_LINE_PREFIX, AI_LINE_PREFIX, width)
    } else {
        // The indent of the row, kept on its continuations, but never
        // more than half the screen: the text must still have room.
        let indent = text
            .chars()
            .take_while(|c| *c == ' ')
            .count()
            .min(width / 2);
        let next = format!("{}{}", " ".repeat(indent), CONTINUATION_MARK);
        wrap(&text, "", &next, width)
    };
    wrapped
        .into_iter()
        .enumerate()
        .map(|(i, text)| Line {
            row: index,
            kind: row.kind(),
            continued: i > 0,
            text,
        })
        .collect()
}

/// The lines of `review` on a screen `width` columns wide (kept within
/// `pezate_render::ai::FRAME_WIDTH_RANGE`), in the order of the rows.
/// `texts` may translate fixed lines and templates.
pub fn layout(review: &Review, width: usize, texts: Option<Texts<'_>>) -> Vec<Line> {
    let width = clamp_width(width);
    let mut lines = Vec::new();
    for (i, row) in review.rows().iter().enumerate() {
        lines.extend(row_lines(i, row, width, texts));
    }
    lines
}

/// The window over the lines of one review.
pub struct Reader<'a> {
    review: &'a Review,
    texts: Option<Texts<'a>>,
    lines: Vec<Line>,
    height: usize,
    top: usize,
    width_in_range: bool,
    end_drawn: bool,
}

impl<'a> Reader<'a> {
    /// Open `review` at its first line, on a screen of `width` columns
    /// and `height` lines for the text (at least 1). Nothing counts as
    /// shown until [`Reader::drawn`] is called, and nothing at all while
    /// `width` is outside `pezate_render::ai::FRAME_WIDTH_RANGE`.
    pub fn new(review: &'a Review, width: usize, height: usize) -> Reader<'a> {
        Reader::with_texts(review, width, height, None)
    }

    /// As [`Reader::new`], with translations of the fixed lines and
    /// templates.
    pub fn with_texts(
        review: &'a Review,
        width: usize,
        height: usize,
        texts: Option<Texts<'a>>,
    ) -> Reader<'a> {
        Reader {
            review,
            texts,
            lines: layout(review, width, texts),
            height: height.max(1),
            top: 0,
            width_in_range: FRAME_WIDTH_RANGE.contains(&width),
            end_drawn: false,
        }
    }

    /// The size changed: lay the lines out again, go back to the first
    /// line, and forget that the end was shown.
    pub fn resize(&mut self, width: usize, height: usize) {
        self.lines = layout(self.review, width, self.texts);
        self.height = height.max(1);
        self.top = 0;
        self.width_in_range = FRAME_WIDTH_RANGE.contains(&width);
        self.end_drawn = false;
    }

    /// Whether the width given last is one the lines can be drawn at as
    /// they were laid out. While it is not, the drawing code shows a
    /// notice and not the window, and [`Reader::drawn`] sets no mark.
    pub fn width_in_range(&self) -> bool {
        self.width_in_range
    }

    fn max_top(&self) -> usize {
        self.lines.len().saturating_sub(self.height)
    }

    fn bottom(&self) -> usize {
        self.top.saturating_add(self.height).min(self.lines.len())
    }

    /// The lines in the window, top to bottom.
    pub fn window(&self) -> &[Line] {
        &self.lines[self.top..self.bottom()]
    }

    /// `(n, m)` for "Line n of m": the number of the last line in the
    /// window, counted from 1, and the number of lines.
    pub fn position(&self) -> (usize, usize) {
        (self.bottom(), self.lines.len())
    }

    /// Whether the window holds the last line.
    pub fn at_end(&self) -> bool {
        self.bottom() == self.lines.len()
    }

    /// One line down.
    pub fn line_down(&mut self) {
        self.top = self.top.saturating_add(1).min(self.max_top());
    }

    /// One line up.
    pub fn line_up(&mut self) {
        self.top = self.top.saturating_sub(1);
    }

    /// One window down.
    pub fn page_down(&mut self) {
        self.top = self.top.saturating_add(self.height).min(self.max_top());
    }

    /// One window up.
    pub fn page_up(&mut self) {
        self.top = self.top.saturating_sub(self.height);
    }

    /// To the first line.
    pub fn home(&mut self) {
        self.top = 0;
    }

    /// To the last line.
    pub fn end(&mut self) {
        self.top = self.max_top();
    }

    /// The drawing code calls this right after it put [`Reader::window`]
    /// on the screen, and not when it drew something else (a notice that
    /// the screen is too small, for one). Moving the window does not
    /// count by itself, and neither does a call made while the width is
    /// outside the range ([`Reader::width_in_range`]): the lines were not
    /// laid out for that screen.
    pub fn drawn(&mut self) {
        if self.width_in_range && self.at_end() {
            self.end_drawn = true;
        }
    }

    /// Whether the last line was shown since the review was opened or the
    /// size last changed. The key that goes on to the question works only
    /// when this is true.
    pub fn was_read_to_end(&self) -> bool {
        self.end_drawn
    }

    /// The mark that the last line was shown, for the answer to this
    /// review; `None` until it was.
    pub fn read_to_end(&self) -> Option<ReadToEnd> {
        self.end_drawn
            .then(|| ReadToEnd::last_row_was_drawn(self.review))
    }
}

#[cfg(test)]
mod tests;

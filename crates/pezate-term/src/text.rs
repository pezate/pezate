// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Text that may be put on the terminal, and the bytes of a screen.
//!
//! A [`Text`] is one line and is made only through pezate-render, so no
//! control character, no `ESC`, no character that hides or reorders
//! text is in it: the only control sequences in the bytes of a
//! [`frame`] are the ones this module writes itself (cursor position,
//! erase to the end of the line, cursor on and off; console_codes(4)).
//! No colour and no attribute is written.
//!
//! Widths are pezate-i18n's ([`pezate_i18n::width`]) and lines are
//! broken by pezate-i18n ([`pezate_i18n::wrap`]); this crate has no
//! width table. Text from outside is counted on the safe side, as
//! pezate-i18n asks of its callers: every character that is not ASCII
//! counts as two columns. Nothing is ever cut off: a line too wide for
//! the screen is broken into more lines ([`Text::wrap`]), and [`frame`]
//! refuses what does not fit instead of dropping it.

use std::io;

use crate::device::Size;

/// One line of text that is safe on a terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    text: String,
    /// From outside pezate (free text, or written by an AI model).
    outside: bool,
}

impl Text {
    /// A text of pezate's own: a fixed text, a translation, or a line
    /// built from those and from values already escaped. It is expected
    /// to be clean; if it is not, it is escaped as free text.
    pub fn own(text: &str) -> Text {
        let text = if text.chars().any(pezate_render::is_unsafe) {
            pezate_render::line(text)
        } else {
            text.to_string()
        };
        Text {
            text,
            outside: false,
        }
    }

    /// A value a person compares exactly (an id, a hash, a path, a
    /// package or unit name): only printable ASCII is kept as it is
    /// ([`pezate_render::ident`]).
    pub fn value(text: &str) -> Text {
        Text {
            text: pezate_render::ident(text),
            outside: false,
        }
    }

    /// Free text from outside on one line ([`pezate_render::line`]).
    pub fn free(text: &str) -> Text {
        Text {
            text: pezate_render::line(text),
            outside: true,
        }
    }

    /// Text written by an AI model, as lines of at most `cols` columns
    /// that all start with `AI> `: each line of it goes through
    /// [`pezate_render::ai::ai_lines_text`], which escapes it and breaks
    /// it itself. Lines that are empty or only white space are not
    /// shown, so a run of line ends pushes nothing down the screen.
    pub fn ai_lines(text: &str, cols: usize) -> Vec<Text> {
        let mut out = Vec::new();
        for line in text.split('\n').filter(|l| !l.trim().is_empty()) {
            for shown in pezate_render::ai::ai_lines_text(line, cols).split('\n') {
                out.push(Text {
                    text: shown.to_string(),
                    outside: true,
                });
            }
        }
        out
    }

    /// The text.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    fn char_cols(&self, c: char) -> usize {
        if self.outside && !c.is_ascii() {
            return 2;
        }
        let mut buf = [0u8; 4];
        pezate_i18n::width(c.encode_utf8(&mut buf))
    }

    /// The terminal columns of the text.
    pub fn cols(&self) -> usize {
        if self.outside {
            self.text.chars().map(|c| self.char_cols(c)).sum()
        } else {
            pezate_i18n::width(&self.text)
        }
    }

    /// The text as lines of at most `cols` columns (at least 2). It is
    /// broken where pezate-i18n breaks a line; a word wider than `cols`
    /// is then cut over several lines. No character but the spaces at a
    /// break is dropped.
    pub fn wrap(&self, cols: usize) -> Vec<Text> {
        let cols = cols.max(2);
        let mut out = Vec::new();
        for line in pezate_i18n::wrap(&self.text, cols, &[]) {
            let mut cur = String::new();
            let mut used = 0;
            for c in line.chars() {
                let w = self.char_cols(c);
                if used + w > cols {
                    out.push(self.like(std::mem::take(&mut cur)));
                    used = 0;
                }
                cur.push(c);
                used += w;
            }
            out.push(self.like(cur));
        }
        out
    }

    fn like(&self, text: String) -> Text {
        Text {
            text,
            outside: self.outside,
        }
    }
}

/// The bytes that put `rows` on a screen of `size`, from the top; the
/// rows below them are cleared. The cursor is hidden, or shown at
/// `cursor` (row and column, from 0).
///
/// Each row is written as: cursor to its first column, erase the line,
/// then the text. Nothing is erased after a text, so a row exactly as
/// wide as the screen keeps its last character.
///
/// An error, and no bytes, when there are more rows than the screen has
/// or a row is wider than the screen: the caller wraps and pages, so
/// that nothing is cut off unseen.
pub fn frame(rows: &[Text], size: Size, cursor: Option<(u16, u16)>) -> io::Result<Vec<u8>> {
    if rows.len() > usize::from(size.rows) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "more rows than the screen has",
        ));
    }
    if rows.iter().any(|r| r.cols() > usize::from(size.cols)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "a row is wider than the screen",
        ));
    }
    let mut out = Vec::new();
    for n in 0..usize::from(size.rows) {
        // Erase first, then write: after a row as wide as the screen
        // the cursor stays on the last column with a wrap pending, and
        // an erase there would take the last character on some
        // terminals.
        out.extend_from_slice(format!("\x1b[{};1H\x1b[K", n + 1).as_bytes());
        if let Some(row) = rows.get(n) {
            out.extend_from_slice(row.as_str().as_bytes());
        }
    }
    match cursor {
        Some((row, col)) => {
            let row = row.min(size.rows.saturating_sub(1));
            let col = col.min(size.cols.saturating_sub(1));
            out.extend_from_slice(format!("\x1b[{};{}H\x1b[?25h", row + 1, col + 1).as_bytes());
        }
        None => out.extend_from_slice(b"\x1b[?25l"),
    }
    Ok(out)
}

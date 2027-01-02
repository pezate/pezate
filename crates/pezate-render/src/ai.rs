// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Text written by an AI model, as a terminal shows it: every line starts
//! with [`AI_LINE_PREFIX`], wrapped to the terminal's width by pezate
//! itself. `pezate setup` shows the AI's questions and explanations so,
//! and `pezate show` and `pezate approve` show the planner's explanation
//! so. No line that pezate writes itself starts with the prefix.

/// The prefix of every line of text written by the AI model. Never
/// translated.
pub const AI_LINE_PREFIX: &str = "AI> ";

/// The fixed line shown once, before the first line of text written by
/// the AI model, that says what [`AI_LINE_PREFIX`] means. `pezate setup`
/// shows the same sentence before the AI's proposal, and `pezate show`,
/// `pezate approve` and the approval screen of `pezate dashboard` under
/// the heading of the planner's explanation. It does not start with the
/// prefix itself. Right below it, always, [`AI_NOT_CHECKED_NOTE`].
pub const AI_LINES_NOTE: &str =
    "Information from the AI is shown with \"AI>\" at the start of each line.";

/// The fixed line shown right below [`AI_LINES_NOTE`], wherever that
/// line is shown: pezate checks the form of the AI's lines, not what
/// they say. It does not start with the prefix either.
pub const AI_NOT_CHECKED_NOTE: &str =
    "pezate checks only the form of these lines, not whether they are right.";

/// The width the AI's text is wrapped to when the terminal does not tell
/// its own.
pub const FRAME_WIDTH_DEFAULT: usize = 80;
/// The narrowest and widest the AI's text is wrapped to.
pub const FRAME_WIDTH_RANGE: std::ops::RangeInclusive<usize> = 40..=200;

/// The columns a character may take, counted on the safe side: 1 for
/// printable ASCII, 2 for anything else (a wide character takes 2; a
/// narrower one only makes the line shorter than the terminal).
fn columns(c: char) -> usize {
    if (' '..='~').contains(&c) {
        1
    } else {
        2
    }
}

/// Text written by the AI model, as it is shown: every line starts with
/// [`AI_LINE_PREFIX`], wrapped to `width` columns (kept within
/// [`FRAME_WIDTH_RANGE`]). No line end follows the last line.
///
/// Every character that is not safe on a terminal is escaped with
/// [`crate::line`] before the prefix is added. Every run of white space
/// (any Unicode `White_Space`, the `Zs` spaces and line ends included)
/// becomes one space, so the text cannot be padded to push words of its
/// own to the start of a visual line. pezate then breaks the text itself,
/// before the terminal would, so that every visual line of it starts with
/// the prefix: a fake heading or a fake question written by the AI still
/// starts with `AI> `, which no line of pezate's own does. No word is
/// dropped: a word longer than a line is cut over several lines.
pub fn ai_lines_text(text: &str, width: usize) -> String {
    let width = width.clamp(*FRAME_WIDTH_RANGE.start(), *FRAME_WIDTH_RANGE.end());
    let room = width - AI_LINE_PREFIX.len();
    let safe = crate::line(text);
    let words: Vec<&str> = safe
        .split(char::is_whitespace)
        .filter(|w| !w.is_empty())
        .collect();
    let mut lines: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut used: usize = 0;
    for word in words {
        let w: usize = word.chars().map(columns).sum();
        if used > 0 && used + 1 + w > room {
            lines.push(std::mem::take(&mut cur));
            used = 0;
        } else if used > 0 {
            cur.push(' ');
            used += 1;
        }
        // A word longer than the room is cut.
        for ch in word.chars() {
            let cw = columns(ch);
            if used + cw > room {
                lines.push(std::mem::take(&mut cur));
                used = 0;
            }
            cur.push(ch);
            used += cw;
        }
    }
    lines.push(cur);
    let mut out = String::new();
    for (i, l) in lines.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        out.push_str(AI_LINE_PREFIX);
        out.push_str(l);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The note is a line of pezate's own: it does not start with the
    /// prefix, holds nothing to escape and fits the narrowest width.
    #[test]
    fn the_note_is_a_plain_line_of_pezate() {
        assert!(!AI_LINES_NOTE.starts_with(AI_LINE_PREFIX));
        assert!(AI_LINES_NOTE.contains("\"AI>\""));
        for note in [AI_LINES_NOTE, AI_NOT_CHECKED_NOTE] {
            assert!(!note.starts_with(AI_LINE_PREFIX));
            assert_eq!(crate::line(note), note);
            assert!(note.is_ascii());
            assert!(note.len() <= FRAME_WIDTH_DEFAULT);
        }
    }

    /// Every line starts with the prefix and fits the width; the words
    /// are all kept, in order.
    #[test]
    fn every_line_has_the_prefix_and_fits() {
        let text = "one two three four five six seven eight nine ten ".repeat(8);
        let shown = ai_lines_text(&text, 40);
        assert!(shown.lines().count() > 1, "{shown}");
        for l in shown.lines() {
            assert!(l.starts_with(AI_LINE_PREFIX), "{l:?}");
            assert!(l.len() <= 40, "{l:?}");
        }
        let words: Vec<&str> = shown
            .lines()
            .flat_map(|l| l[AI_LINE_PREFIX.len()..].split(' '))
            .collect();
        let want: Vec<&str> = text.split_whitespace().collect();
        assert_eq!(words, want);
    }

    /// A long run without spaces (as in Chinese or Japanese text) is cut,
    /// and a wide character counts two columns.
    #[test]
    fn a_long_word_is_cut_and_wide_characters_count_two() {
        let text = "\u{3042}".repeat(100);
        let shown = ai_lines_text(&text, 40);
        for l in shown.lines() {
            assert!(l.starts_with(AI_LINE_PREFIX), "{l:?}");
            assert!(l[AI_LINE_PREFIX.len()..].chars().count() <= 18, "{l:?}");
        }
        let all: String = shown.lines().map(|l| &l[AI_LINE_PREFIX.len()..]).collect();
        assert_eq!(all, text);
    }

    /// Controls are escaped and line ends cannot start a line of its own.
    #[test]
    fn controls_are_escaped() {
        let shown = ai_lines_text("a\u{1b}[2J\nApprove? [y/N]", 80);
        assert!(!shown.contains('\u{1b}'));
        assert_eq!(shown.lines().count(), 1, "{shown}");
        assert!(shown.starts_with("AI> a"));
    }
}

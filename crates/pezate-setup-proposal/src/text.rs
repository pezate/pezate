// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The character rules of the display texts of a proposal (`text`,
//! `reason`, `summary`).
//!
//! These texts are written by the AI and shown to a person next to the
//! machine's difference. A text that could move the cursor, clear the
//! screen, reorder what is shown or hide characters could hide a line of
//! the difference, so such a text is refused, not escaped: the whole
//! proposal fails and nothing of it is shown.

use crate::ucd::{in_table, COMBINING_MARK, FORMAT_OR_IGNORABLE};
use crate::{codes, Error, MAX_TEXT_CHARS};

/// Most combining marks (general category Mn, Mc or Me) in a row. A
/// longer run stacks marks above and below the line ("Zalgo" text) and
/// can cover the neighbouring lines of the difference.
pub const MAX_COMBINING_RUN: usize = 4;

/// Whether `c` may not appear in a display text:
///
/// - every C0 control (tab, newline and ESC included), DEL and every C1
///   control (U+0080 to U+009F, which hold the 8-bit CSI and OSC);
/// - every character of general category Cf (format: the bidirectional
///   marks, embeddings, overrides and isolates, the zero-width
///   characters, the invisible operators, the Arabic number signs and
///   end of ayah, the interlinear annotation marks, the Egyptian
///   hieroglyph format controls, the shorthand format controls, the
///   musical symbol format characters, the tags, ...);
/// - every character with the property Default_Ignorable_Code_Point
///   (the soft hyphen, the combining grapheme joiner, the Hangul
///   fillers, the Khmer inherent vowels, the Mongolian free variation
///   selectors, the variation selectors, the reserved default ignorable
///   ranges, ...);
/// - U+2800 BRAILLE PATTERN BLANK, which shows nothing either;
/// - the line and paragraph separators;
/// - private-use characters and noncharacters, whose look nobody can
///   check.
///
/// The Cf and Default_Ignorable_Code_Point ranges are those of Unicode
/// 16.0.0 ([`crate::ucd`]). Unassigned code points (Cn) are not refused
/// as a whole, only where they are noncharacters or default ignorable.
// Refusing every unassigned code point would need about 730 ranges;
// left out to keep the table small.
pub fn refused_char(c: char) -> bool {
    let u = u32::from(c);
    matches!(
        u,
        0x00..=0x1f
            | 0x7f..=0x9f
            | 0x2028..=0x2029
            | 0xe000..=0xf8ff
            | 0xfdd0..=0xfdef
            | 0xf0000..=0x10ffff
    ) || (u & 0xfffe) == 0xfffe
        || in_table(FORMAT_OR_IGNORABLE, u)
}

/// Whether `c` is a combining mark (general category Mn, Mc or Me, of
/// Unicode 16.0.0).
pub fn combining_mark(c: char) -> bool {
    in_table(COMBINING_MARK, u32::from(c))
}

/// Whether `s` has more than [`MAX_COMBINING_RUN`] combining marks in a
/// row.
fn too_many_marks(s: &str) -> bool {
    let mut run = 0usize;
    for c in s.chars() {
        if combining_mark(c) {
            run += 1;
            if run > MAX_COMBINING_RUN {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}

/// Check one display text: 1 to [`MAX_TEXT_CHARS`] characters, not only
/// white space, no [`refused_char`] and no more than
/// [`MAX_COMBINING_RUN`] combining marks in a row. The character checks
/// come first, so a text that is long and holds an escape is refused for
/// the escape.
pub fn check(s: &str, field: &'static str) -> Result<(), Error> {
    if s.chars().any(refused_char) || too_many_marks(s) {
        return Err(Error::at(codes::TEXT_CHAR, field));
    }
    if s.trim().is_empty() || s.chars().count() > MAX_TEXT_CHARS {
        return Err(Error::at(codes::TEXT_LENGTH, field));
    }
    Ok(())
}

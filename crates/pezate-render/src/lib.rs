// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Make untrusted text safe to show on a terminal.
//!
//! Text that reaches the approval screen or a notification may come from an
//! advisory, a package, a log or an AI. It must not be able to move the cursor,
//! change colours, hide characters or reorder what the reader sees. Every
//! character that could do so is replaced with a visible escape such as
//! `\u{202E}`, so the reader can tell that something was there.
//!
//! Three entry points, from strictest to loosest:
//!
//! - [`ident`] for identifiers and values that a human must compare exactly
//!   (package names, versions, paths, unit names, values in a script's value
//!   table). Only printable ASCII is shown as-is.
//! - [`line`] for free text on one line (an AI explanation, an advisory title).
//! - [`block`] for free text that may span lines.
//!
//! [`bytes`] renders data that may not be UTF-8.
//!
//! Callers must not truncate rendered text that is being approved; wrap it
//! instead, so nothing placed at the end can be hidden.
//!
//! [`heading`] holds the fixed headings of the approval screen,
//! [`hand_off`] the fixed texts of a procedure handed to a person to run,
//! and [`ai`] the way text written by an AI model is shown (every line
//! after `AI> `).

pub mod ai;
pub mod hand_off;
pub mod heading;
mod ucd;

/// Most combining marks (general category Mn or Me, in any script) allowed
/// in a row before the rest are escaped. Long stacks of combining marks can
/// spill over neighbouring lines.
pub const MAX_COMBINING: usize = 3;

/// Unicode Default_Ignorable_Code_Point, as listed in
/// `DerivedCoreProperties.txt` (Unicode 15.1). These render as nothing.
///
/// TODO(test): compare against the published table, kept as versioned test data.
fn is_default_ignorable(u: u32) -> bool {
    matches!(u,
        0x00AD
        | 0x034F
        | 0x061C
        | 0x115F..=0x1160
        | 0x17B4..=0x17B5
        | 0x180B..=0x180F
        | 0x200B..=0x200F
        | 0x202A..=0x202E
        | 0x2060..=0x206F
        | 0x3164
        | 0xFE00..=0xFE0F
        | 0xFEFF
        | 0xFFA0
        | 0xFFF0..=0xFFF8
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A
        | 0xE0000..=0xE0FFF
    )
}

/// Is this character one that must never reach a terminal as-is?
///
/// Covers C0 and C1 controls, DEL, default-ignorable characters (which include
/// the bidirectional controls and zero-width characters), line and paragraph
/// separators, and interlinear annotation characters.
pub fn is_unsafe(c: char) -> bool {
    let u = u32::from(c);
    matches!(u,
        0x00..=0x1F          // C0 controls, including ESC
        | 0x7F               // DEL
        | 0x80..=0x9F        // C1 controls
        | 0x2028 | 0x2029    // line and paragraph separators
        | 0xFFF9..=0xFFFB    // interlinear annotation
    ) || is_default_ignorable(u)
}

/// Is this a combining mark that is drawn on the character before it?
///
/// Every code point of general category Mn (nonspacing mark) or Me
/// (enclosing mark), from the Unicode Character Database 15.0.0, in every
/// script: any of them can be stacked. Spacing marks (Mc) take a place of
/// their own and are not counted. [`ident`] escapes every non-ASCII
/// character anyway.
fn is_combining(c: char) -> bool {
    ucd::in_table(ucd::NONSPACING_OR_ENCLOSING_MARK, u32::from(c))
}

fn push_escaped(out: &mut String, c: char) {
    use std::fmt::Write;
    // Writing to a String cannot fail.
    let _ = write!(out, "\\u{{{:04X}}}", u32::from(c));
}

fn render(input: &str, keep_newline: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut combining = 0usize;
    for c in input.chars() {
        if is_combining(c) {
            combining += 1;
            if combining > MAX_COMBINING {
                push_escaped(&mut out, c);
                continue;
            }
        } else {
            combining = 0;
        }
        if c == '\n' && keep_newline {
            out.push('\n');
        } else if c == '\\' {
            out.push_str("\\\\");
        } else if is_unsafe(c) {
            push_escaped(&mut out, c);
        } else {
            out.push(c);
        }
    }
    out
}

/// Render text for a single line: every unsafe character, including newline
/// and tab, becomes a visible escape. A literal backslash is doubled so that
/// an escape in the input cannot be confused with one we added.
pub fn line(input: &str) -> String {
    render(input, false)
}

/// Render text that may span lines: like [`line`], but `\n` is kept as a line
/// break. `\r` and every other control is escaped.
pub fn block(input: &str) -> String {
    render(input, true)
}

/// Render an identifier or a value that a human must compare exactly.
///
/// Only printable ASCII (space to `~`) is shown as-is; everything else,
/// including letters that merely look like ASCII, is escaped. Use
/// [`ident_needs_mark`] to put a warning next to such a value.
pub fn ident(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if (' '..='~').contains(&c) {
            out.push(c);
        } else {
            push_escaped(&mut out, c);
        }
    }
    out
}

/// Does [`ident`] escape anything in this input?
pub fn ident_needs_mark(input: &str) -> bool {
    !input.chars().all(|c| (' '..='~').contains(&c))
}

/// Render bytes that may not be UTF-8 (file contents, command output).
///
/// Valid UTF-8 runs are rendered like [`block`]; each byte that is not part
/// of valid UTF-8 becomes `\xHH`. The input is never altered silently.
pub fn bytes(input: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    loop {
        match std::str::from_utf8(rest) {
            Ok(s) => {
                out.push_str(&block(s));
                return out;
            }
            Err(e) => {
                let (good, bad) = rest.split_at(e.valid_up_to());
                // `good` is valid UTF-8 by construction.
                if let Ok(s) = std::str::from_utf8(good) {
                    out.push_str(&block(s));
                }
                let n = e.error_len().unwrap_or(bad.len()).clamp(1, bad.len());
                for b in &bad[..n] {
                    let _ = write!(out, "\\x{b:02X}");
                }
                rest = &bad[n..];
                if rest.is_empty() {
                    return out;
                }
            }
        }
    }
}

/// Does rendering with [`line`] or [`block`] change anything? Use this to add
/// a visible mark next to text that contained hidden or control characters.
pub fn had_unsafe(input: &str) -> bool {
    let mut combining = 0usize;
    for c in input.chars() {
        if is_combining(c) {
            combining += 1;
            if combining > MAX_COMBINING {
                return true;
            }
        } else {
            combining = 0;
        }
        if is_unsafe(c) {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn plain_text_is_unchanged() {
        assert_eq!(
            line("openssl 3.0.13-0ubuntu3.5"),
            "openssl 3.0.13-0ubuntu3.5"
        );
        assert_eq!(block("a\nb"), "a\nb");
        // Non-ASCII text that is not a control stays as it is in free text.
        assert_eq!(line("\u{65E5}\u{672C}"), "\u{65E5}\u{672C}");
    }

    #[test]
    fn escapes_terminal_controls() {
        assert_eq!(line("\u{1b}[2J"), "\\u{001B}[2J");
        assert_eq!(line("a\rb"), "a\\u{000D}b");
        assert_eq!(line("a\nb"), "a\\u{000A}b");
        assert_eq!(block("a\rb"), "a\\u{000D}b");
        assert_eq!(line("\u{9b}31m"), "\\u{009B}31m");
        assert_eq!(line("x\u{7f}"), "x\\u{007F}");
    }

    #[test]
    fn escapes_bidi_and_invisible() {
        assert_eq!(line("abc\u{202e}fed"), "abc\\u{202E}fed");
        assert_eq!(line("a\u{2066}b\u{2069}"), "a\\u{2066}b\\u{2069}");
        assert_eq!(line("a\u{200b}b"), "a\\u{200B}b");
        assert_eq!(line("\u{feff}x"), "\\u{FEFF}x");
        assert_eq!(line("a\u{e0041}"), "a\\u{E0041}");
        assert!(had_unsafe("ok\u{200d}"));
        assert!(!had_unsafe("ok"));
    }

    #[test]
    fn escapes_more_default_ignorables() {
        for c in [
            '\u{00AD}',
            '\u{034F}',
            '\u{17B4}',
            '\u{180B}',
            '\u{180F}',
            '\u{2065}',
            '\u{FE0F}',
            '\u{FFF0}',
            '\u{1BCA0}',
            '\u{1D173}',
            '\u{E0100}',
        ] {
            assert!(is_unsafe(c), "{:04X}", u32::from(c));
            assert!(line(&c.to_string()).starts_with("\\u{"));
        }
    }

    #[test]
    fn backslash_cannot_forge_an_escape() {
        // An attacker writing the six characters \u{202E} must not look like
        // a real escape produced by us.
        assert_eq!(line("\\u{202E}"), "\\\\u{202E}");
        assert_eq!(ident("\\x41"), "\\\\x41");
    }

    #[test]
    fn ident_escapes_lookalikes() {
        // Cyrillic small a (U+0430) looks like Latin a.
        assert_eq!(ident("op\u{0430}nssl"), "op\\u{0430}nssl");
        assert!(ident_needs_mark("op\u{0430}nssl"));
        assert_eq!(ident("/etc/nginx/nginx.conf"), "/etc/nginx/nginx.conf");
        assert!(!ident_needs_mark("libc6 2.39-0ubuntu8.3"));
        assert_eq!(ident("a\tb"), "a\\u{0009}b");
        assert_eq!(ident("\u{E000}"), "\\u{E000}");
    }

    #[test]
    fn limits_combining_stacks() {
        let s = "a\u{0301}\u{0302}\u{0303}\u{0304}\u{0305}";
        assert_eq!(line(s), "a\u{0301}\u{0302}\u{0303}\\u{0304}\\u{0305}");
        assert!(had_unsafe(s));
        assert!(!had_unsafe("e\u{0301}"));
    }

    #[test]
    fn limits_combining_stacks_in_every_script() {
        // Nonspacing marks outside the Latin, Cyrillic, Hebrew and Arabic
        // blocks: Thai, Tibetan, Devanagari, Myanmar and a supplementary
        // plane block (Adlam).
        for (base, mark) in [
            ('\u{0E01}', '\u{0E49}'),
            ('\u{0F40}', '\u{0F71}'),
            ('\u{0915}', '\u{0901}'),
            ('\u{1000}', '\u{102D}'),
            ('\u{1E900}', '\u{1E944}'),
        ] {
            let s: String = std::iter::once(base)
                .chain(std::iter::repeat_n(mark, 5))
                .collect();
            let shown = format!("{mark}{mark}{mark}");
            let esc = format!("\\u{{{:04X}}}", u32::from(mark));
            assert_eq!(line(&s), format!("{base}{shown}{esc}{esc}"), "{mark:?}");
            assert!(had_unsafe(&s), "{mark:?}");
            let three: String = s.chars().take(4).collect();
            assert_eq!(line(&three), three);
            assert!(!had_unsafe(&three));
        }
        // Enclosing marks (Me) outside those blocks count too.
        let s = "a\u{A670}\u{A670}\u{A670}\u{A670}";
        assert_eq!(line(s), "a\u{A670}\u{A670}\u{A670}\\u{A670}");
        // Spacing marks (Mc) take a place of their own and are not counted:
        // a Myanmar syllable with two of them and two nonspacing marks.
        let s = "\u{1000}\u{103C}\u{103D}\u{1031}\u{1038}";
        assert_eq!(block(s), s);
        assert!(!had_unsafe(s));
        // Thai text with one mark per letter is unchanged.
        let s = "\u{0E17}\u{0E35}\u{0E48}\u{0E19}\u{0E35}\u{0E48}";
        assert_eq!(block(s), s);
    }

    #[test]
    fn the_mark_table_is_sorted_and_has_exact_boundaries() {
        let t = ucd::NONSPACING_OR_ENCLOSING_MARK;
        for w in t.windows(2) {
            assert!(w[0].0 <= w[0].1, "{:X}", w[0].0);
            // Sorted, not overlapping and not adjacent.
            assert!(w[0].1 + 1 < w[1].0, "{:X} {:X}", w[0].1, w[1].0);
        }
        assert_eq!(t.first(), Some(&(0x300, 0x36F)));
        assert_eq!(t.last(), Some(&(0xE0100, 0xE01EF)));
        for (lo, hi) in [
            (0x0300, 0x036F), // Combining Diacritical Marks
            (0x0483, 0x0489), // Cyrillic, with the enclosing Me ones
            (0x0E47, 0x0E4E), // Thai
            (0x0F71, 0x0F7E), // Tibetan
            (0x1AB0, 0x1ACE), // Combining Diacritical Marks Extended
            (0x1DC0, 0x1DFF), // Combining Diacritical Marks Supplement
            (0x20D0, 0x20F0), // Combining Diacritical Marks for Symbols
            (0xA66F, 0xA672), // Cyrillic, with the enclosing Me ones
            (0xFE20, 0xFE2F), // Combining Half Marks
        ] {
            assert!(ucd::in_table(t, lo) && ucd::in_table(t, hi), "{lo:X}");
            assert!(!ucd::in_table(t, lo - 1), "{:X}", lo - 1);
            assert!(!ucd::in_table(t, hi + 1), "{:X}", hi + 1);
        }
        // Spacing marks (Mc) are not in it.
        for u in [0x0903, 0x093E, 0x0F7F, 0x102B, 0x1031, 0x103C] {
            assert!(!ucd::in_table(t, u), "{u:X}");
        }
    }

    #[test]
    fn bytes_shows_invalid_utf8() {
        assert_eq!(bytes(b"ok"), "ok");
        assert_eq!(bytes(b"a\x9bb"), "a\\x9Bb");
        assert_eq!(bytes(b"\xff\xfe"), "\\xFF\\xFE");
        assert_eq!(bytes(b"x\xe2\x80"), "x\\xE2\\x80");
        assert_eq!(bytes(b"\x1b[0m"), "\\u{001B}[0m");
    }
}

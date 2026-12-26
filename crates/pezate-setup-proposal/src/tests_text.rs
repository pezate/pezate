// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the character rules of the display texts. The expected
//! values are taken from the Unicode Character Database 16.0.0.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::text::{check, combining_mark, refused_char, MAX_COMBINING_RUN};
use crate::ucd::{COMBINING_MARK, FORMAT_OR_IGNORABLE};
use crate::{codes, read};

fn ch(u: u32) -> char {
    char::from_u32(u).unwrap()
}

#[test]
fn the_tables_are_sorted_and_disjoint() {
    for table in [FORMAT_OR_IGNORABLE, COMBINING_MARK] {
        for &(lo, hi) in table {
            assert!(lo <= hi, "{lo:X}..{hi:X}");
            assert!(char::from_u32(lo).is_some() && char::from_u32(hi).is_some());
        }
        for w in table.windows(2) {
            // Not overlapping and not adjacent (adjacent ones are joined).
            assert!(w[0].1 + 1 < w[1].0, "{:X?} {:X?}", w[0], w[1]);
        }
    }
}

#[test]
fn every_format_range_is_refused_at_both_ends() {
    for &(lo, hi) in FORMAT_OR_IGNORABLE {
        assert!(refused_char(ch(lo)), "U+{lo:04X}");
        assert!(refused_char(ch(hi)), "U+{hi:04X}");
    }
}

/// The ranges new to this check, each with the code points just outside
/// it, which are allowed.
#[test]
fn the_new_format_ranges_have_exact_boundaries() {
    let ranges: &[(u32, u32)] = &[
        // Arabic number signs.
        (0x600, 0x605),
        // Arabic end of ayah.
        (0x6dd, 0x6dd),
        // Syriac abbreviation mark.
        (0x70f, 0x70f),
        // Arabic pound and piastre marks above.
        (0x890, 0x891),
        // Arabic disputed end of ayah.
        (0x8e2, 0x8e2),
        // Braille pattern blank.
        (0x2800, 0x2800),
        // Kaithi number signs.
        (0x110bd, 0x110bd),
        (0x110cd, 0x110cd),
        // Egyptian hieroglyph format controls.
        (0x13430, 0x1343f),
    ];
    for &(lo, hi) in ranges {
        for u in lo..=hi {
            assert!(refused_char(ch(u)), "U+{u:04X}");
        }
        assert!(!refused_char(ch(lo - 1)), "U+{:04X}", lo - 1);
        assert!(!refused_char(ch(hi + 1)), "U+{:04X}", hi + 1);
    }
}

#[test]
fn the_kept_ranges_have_exact_boundaries() {
    let refused: &[u32] = &[
        0xad, 0x34f, 0x61c, 0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b, 0x180f, 0x200b, 0x200f, 0x2028,
        0x2029, 0x202a, 0x202e, 0x2060, 0x206f, 0x3164, 0xfe00, 0xfe0f, 0xfeff, 0xffa0, 0xfff0,
        0xfffb, 0x1bca0, 0x1bca3, 0x1d173, 0x1d17a, 0xe0000, 0xe0fff,
    ];
    let allowed: &[u32] = &[
        0xa0, 0xac, 0xae, 0x34e, 0x350, 0x61b, 0x61d, 0x115e, 0x1161, 0x17b3, 0x17b6, 0x180a,
        0x1810, 0x200a, 0x2010, 0x2027, 0x202f, 0x205f, 0x2070, 0x2801, 0x27ff, 0x3163, 0x3165,
        0xfdff, 0xfe10, 0xfefe, 0xff00, 0xff9f, 0xffa1, 0xffef, 0xfffc, 0xfffd, 0x1bc9f, 0x1bca4,
        0x1d172, 0x1d17b, 0xdfffd, 0xe1000,
    ];
    for &u in refused {
        assert!(refused_char(ch(u)), "U+{u:04X}");
    }
    for &u in allowed {
        assert!(!refused_char(ch(u)), "U+{u:04X}");
    }
}

#[test]
fn ordinary_text_is_allowed() {
    for s in [
        "Serve the web site.",
        "caf\u{e9}",
        "cafe\u{301}",
        "\u{65e5}\u{672c}\u{8a9e}",
        "\u{915}\u{94d}\u{937}\u{93f}",
        "\u{1f600}",
    ] {
        assert!(check(s, "reason").is_ok(), "{s:?}");
    }
}

#[test]
fn the_combining_ranges_have_exact_boundaries() {
    // (first mark, last mark) of the common blocks, with the code points
    // just outside, which are not marks.
    let ranges: &[(u32, u32)] = &[
        // Combining Diacritical Marks.
        (0x300, 0x36f),
        // Combining Diacritical Marks Extended (assigned part).
        (0x1ab0, 0x1ace),
        // Combining Diacritical Marks Supplement.
        (0x1dc0, 0x1dff),
        // Combining Diacritical Marks for Symbols (assigned part).
        (0x20d0, 0x20f0),
        // Combining Half Marks.
        (0xfe20, 0xfe2f),
        // Cyrillic combining marks, with the enclosing Me ones.
        (0x483, 0x489),
        // Variation Selectors Supplement (also refused as ignorable).
        (0xe0100, 0xe01ef),
    ];
    for &(lo, hi) in ranges {
        for u in lo..=hi {
            assert!(combining_mark(ch(u)), "U+{u:04X}");
        }
        assert!(!combining_mark(ch(lo - 1)), "U+{:04X}", lo - 1);
        assert!(!combining_mark(ch(hi + 1)), "U+{:04X}", hi + 1);
    }
    // A spacing mark (Mc) and an enclosing mark (Me).
    assert!(combining_mark('\u{903}'));
    assert!(combining_mark('\u{20dd}'));
    // The first and last marks of the table.
    assert_eq!(COMBINING_MARK.first(), Some(&(0x300, 0x36f)));
    assert_eq!(COMBINING_MARK.last(), Some(&(0xe0100, 0xe01ef)));
}

#[test]
fn more_than_four_combining_marks_in_a_row_are_refused() {
    let base = "a";
    let mark = "\u{301}";
    for n in 0..=MAX_COMBINING_RUN {
        let s = format!("{base}{}", mark.repeat(n));
        assert!(check(&s, "reason").is_ok(), "{n}");
    }
    let s = format!("{base}{}", mark.repeat(MAX_COMBINING_RUN + 1));
    assert_eq!(check(&s, "reason").unwrap_err().code, codes::TEXT_CHAR);
    // A base resets the count.
    let s = format!("a{m}b{m}", m = mark.repeat(MAX_COMBINING_RUN));
    assert!(check(&s, "reason").is_ok());
    // Mixed categories count together: Mn, Mc and Me.
    let s = "a\u{300}\u{903}\u{20dd}\u{1dc0}\u{fe20}";
    assert_eq!(check(s, "reason").unwrap_err().code, codes::TEXT_CHAR);
    // Marks with no base at all.
    let s = "\u{300}".repeat(MAX_COMBINING_RUN + 1);
    assert_eq!(check(&s, "reason").unwrap_err().code, codes::TEXT_CHAR);
}

#[test]
fn a_mark_run_in_a_proposal_refuses_it() {
    let text = format!(
        r#"{{"schema":"{}","kind":"propose","summary":"Z{}","changes":[{{"field":"level_b.enabled","op":"set","value":true,"reason":"Found."}}]}}"#,
        crate::SCHEMA,
        "\\u0301".repeat(MAX_COMBINING_RUN + 1)
    );
    assert_eq!(read(text.as_bytes()).unwrap_err().code, codes::TEXT_CHAR);
}

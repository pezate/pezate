// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Marked parts of rows: cyan and bold, each reset right after it.

use crate::{frame, frame_marked, Look, Mark, Size, Text, SGR_BOLD, SGR_CYAN, SGR_RESET};

const SCREEN: Size = Size { cols: 20, rows: 3 };

fn mark(row: usize, start: usize, end: usize, look: Look) -> Mark {
    Mark {
        row,
        start,
        end,
        look,
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn a_marked_part_is_its_look_the_part_and_the_reset() {
    let rows = [Text::own("+- > Title --+"), Text::own("| x |")];
    let marks = [
        mark(0, 0, 3, Look::Accent),
        mark(0, 3, 10, Look::Strong),
        mark(0, 10, 14, Look::Accent),
        mark(1, 0, 1, Look::Accent),
        mark(1, 4, 5, Look::Accent),
    ];
    let got = text(&frame_marked(&rows, &marks, SCREEN, None).unwrap());
    let (c, b, r) = (text(SGR_CYAN), text(SGR_BOLD), text(SGR_RESET));
    assert!(
        got.contains(&format!("{c}+- {r}{b}> Title{r}{c} --+{r}")),
        "{got:?}"
    );
    assert!(got.contains(&format!("{c}|{r} x {c}|{r}")), "{got:?}");
    // Nothing is left on: the last attribute sequence is a reset.
    let last = got.rfind("m").unwrap();
    assert!(got[..=last].ends_with(&r), "{got:?}");
}

#[test]
fn without_marks_the_bytes_are_those_of_frame() {
    let rows = [Text::own("+--+"), Text::own("|  |")];
    assert_eq!(
        frame_marked(&rows, &[], SCREEN, Some((1, 1))).unwrap(),
        frame(&rows, SCREEN, Some((1, 1))).unwrap()
    );
    // Marks of rows that are not there change nothing.
    assert_eq!(
        frame_marked(&rows, &[mark(2, 0, 1, Look::Accent)], SCREEN, None).unwrap(),
        frame(&rows, SCREEN, None).unwrap()
    );
}

#[test]
fn a_row_with_a_bad_mark_is_drawn_with_none() {
    let rows = [Text::own("+- \u{65e5} -+"), Text::own("|ab|")];
    let plain = frame(&rows, SCREEN, None).unwrap();
    for bad in [
        // Off a character boundary.
        mark(0, 0, 4, Look::Accent),
        // Empty, reversed, outside the text.
        mark(1, 1, 1, Look::Accent),
        mark(1, 2, 1, Look::Accent),
        mark(1, 3, 9, Look::Accent),
    ] {
        let got = frame_marked(&rows, &[bad], SCREEN, None).unwrap();
        assert_eq!(got, plain, "{bad:?}");
    }
    // Overlapping marks of one row: that row has none, the other keeps
    // its own.
    let got = text(
        &frame_marked(
            &rows,
            &[
                mark(1, 0, 2, Look::Accent),
                mark(1, 1, 3, Look::Strong),
                mark(0, 0, 1, Look::Accent),
            ],
            SCREEN,
            None,
        )
        .unwrap(),
    );
    assert!(got.contains("|ab|"), "{got:?}");
    assert!(got.contains(&format!("{}+{}", text(SGR_CYAN), text(SGR_RESET))));
}

#[test]
fn the_terminal_reset_turns_every_attribute_off() {
    let reset = crate::TERMINAL_RESET;
    assert!(reset.windows(SGR_RESET.len()).any(|w| w == SGR_RESET));
}

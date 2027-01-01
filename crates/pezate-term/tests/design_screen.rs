// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The bytes pezate-term writes, against the table the terminal tests
//! read (R5 of the TUI test design, kept in ci/tui/tui_drive.py): every
//! mode turned on when entering is turned off by the reset, every
//! sequence written is in the table, and no query or control string is
//! ever written. Then hostile text through the drawing functions (I5 to
//! I8): only the sequences of a frame reach the terminal, AI lines keep
//! their mark, nothing is cut, and widths in English and Japanese (TUI
//! specification sections 4.1 and 4.6; ECMA-48 for the forms).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use pezate_term::{frame, Size, Text, TERMINAL_ENTER, TERMINAL_RESET};

/// The terminal tests' table, read from the harness so that the two
/// cannot differ.
const DRIVE: &str = include_str!("../../../ci/tui/tui_drive.py");

/// The quoted strings of the tuple `name = (` ... `)` in the R5 block of
/// the harness.
fn table(name: &str) -> Vec<String> {
    let begin = DRIVE.find("# R5 TABLE BEGIN").expect("R5 TABLE BEGIN");
    let end = DRIVE.find("# R5 TABLE END").expect("R5 TABLE END");
    let block = &DRIVE[begin..end];
    let start = block
        .find(&format!("\n{name} = (\n"))
        .unwrap_or_else(|| panic!("{name} in the R5 block"));
    let body = &block[start..];
    let close = body.find("\n)\n").expect("end of the tuple");
    let mut out = Vec::new();
    let mut rest = &body[..close];
    while let Some(a) = rest.find('"') {
        let b = rest[a + 1..].find('"').expect("closing quote") + a + 1;
        out.push(rest[a + 1..b].to_string());
        rest = &rest[b + 1..];
    }
    assert!(!out.is_empty(), "{name} is empty");
    out
}

fn pairs() -> Vec<(String, String)> {
    let flat = table("RESTORED_BY_RESET");
    assert_eq!(flat.len() % 2, 0);
    flat.chunks(2)
        .map(|p| (p[0].clone(), p[1].clone()))
        .collect()
}

/// One item of the bytes written: a character of text or a control.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Char(char),
    Seq(String),
}

/// The name of each control in `bytes`, as the harness names them
/// (ECMA-48: a CSI is `ESC [`, parameter bytes 0x30-0x3F, intermediate
/// bytes 0x20-0x2F, a final byte 0x40-0x7E; other escape sequences are
/// `ESC`, intermediates, a final byte 0x30-0x7E). A control string, a
/// malformed sequence or a C0/C1 control other than CR, LF and SI is
/// named so that it is in no table.
fn tokens(bytes: &[u8]) -> Vec<Tok> {
    let text = std::str::from_utf8(bytes).expect("UTF-8");
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c != '\x1b' {
            out.push(match c {
                '\r' => Tok::Seq("CR".into()),
                '\n' => Tok::Seq("LF".into()),
                '\x0f' => Tok::Seq("SI".into()),
                c if c.is_control() => Tok::Seq(format!("CONTROL {:#x}", c as u32)),
                c => Tok::Char(c),
            });
            i += 1;
            continue;
        }
        if chars.get(i + 1) == Some(&'[') {
            let mut j = i + 2;
            while j < chars.len() && ('\x30'..='\x3f').contains(&chars[j]) {
                j += 1;
            }
            let params: String = chars[i + 2..j].iter().collect();
            while j < chars.len() && ('\x20'..='\x2f').contains(&chars[j]) {
                j += 1;
            }
            let Some(&fin) = chars.get(j).filter(|f| ('\x40'..='\x7e').contains(*f)) else {
                out.push(Tok::Seq("BAD CSI".into()));
                return out;
            };
            let body: String = chars[i + 2..j].iter().collect();
            let private = params.starts_with(['?', '<', '=', '>']);
            let name = if private {
                format!("CSI {body}{fin}")
            } else if fin == 'm' {
                assert!(body.chars().all(|c| c.is_ascii_digit() || c == ';'));
                "CSI m".to_string()
            } else {
                let mut n = String::new();
                let mut digit = false;
                for c in body.chars() {
                    if c.is_ascii_digit() {
                        if !digit {
                            n.push('n');
                        }
                        digit = true;
                    } else {
                        n.push(c);
                        digit = false;
                    }
                }
                format!("CSI {n}{fin}")
            };
            out.push(Tok::Seq(name));
            i = j + 1;
            continue;
        }
        let mut j = i + 1;
        while j < chars.len() && ('\x20'..='\x2f').contains(&chars[j]) {
            j += 1;
        }
        match chars.get(j) {
            Some(&f) if ('\x30'..='\x7e').contains(&f) && !"[]PX^_".contains(f) => {
                let parts: Vec<String> = chars[i + 1..=j].iter().map(|c| c.to_string()).collect();
                out.push(Tok::Seq(format!("ESC {}", parts.join(" "))));
                i = j + 1;
            }
            _ => {
                out.push(Tok::Seq("CONTROL STRING OR BAD ESC".into()));
                return out;
            }
        }
    }
    out
}

fn seqs(bytes: &[u8]) -> Vec<String> {
    tokens(bytes)
        .into_iter()
        .filter_map(|t| match t {
            Tok::Seq(s) => Some(s),
            Tok::Char(_) => None,
        })
        .collect()
}

#[test]
fn r5_every_mode_entered_is_turned_off_by_the_reset() {
    let allowed: BTreeSet<String> = table("ALLOWED_SEQUENCES").into_iter().collect();
    let no_restore: BTreeSet<String> = table("NO_RESTORE_NEEDED").into_iter().collect();
    let pairs = pairs();
    let enter = seqs(TERMINAL_ENTER);
    let reset = seqs(TERMINAL_RESET);
    // Nothing but controls in either.
    assert!(tokens(TERMINAL_ENTER)
        .iter()
        .all(|t| matches!(t, Tok::Seq(_))));
    assert!(tokens(TERMINAL_RESET)
        .iter()
        .all(|t| matches!(t, Tok::Seq(_))));
    for name in enter.iter().chain(&reset) {
        assert!(allowed.contains(name), "{name} is not in the R5 table");
    }
    for name in &enter {
        let on = pairs.iter().find(|(a, _)| a == name);
        let default = pairs.iter().any(|(_, b)| b == name);
        match on {
            Some((_, off)) => assert!(reset.contains(off), "{name}: no {off} in the reset"),
            None => assert!(
                default || no_restore.contains(name),
                "{name} entered: neither a mode with its way back nor a default"
            ),
        }
    }
    // Every mode the terminal tests let a view turn on is turned off by
    // the reset, also those this crate does not turn on itself.
    for (on, off) in &pairs {
        assert!(allowed.contains(on) && allowed.contains(off));
        assert!(reset.contains(off), "{on}: no {off} in the reset");
    }
    // Leaving the alternate screen comes right after the two resets that
    // put the cursor home (so they move only the alternate screen's
    // cursor), showing the cursor last.
    assert_eq!(reset[..3], ["CSI r", "CSI ?6l", "CSI ?1049l"]);
    assert!(!reset[3..].iter().any(|n| n == "CSI r" || n == "CSI ?6l"));
    assert_eq!(reset.last().map(String::as_str), Some("CSI ?25h"));
    // The mouse: every kind off, none ever on.
    for m in [9, 1000, 1002, 1003, 1005, 1006, 1015] {
        assert!(reset.contains(&format!("CSI ?{m}l")));
        assert!(!allowed.contains(&format!("CSI ?{m}h")));
    }
}

#[test]
fn r5_the_table_holds_no_query_and_no_control_string() {
    let allowed = table("ALLOWED_SEQUENCES");
    for q in [
        "CSI nn", "CSI n", "CSI c", "CSI >c", "CSI nc", "CSI nt", "CSI n;nt", "CSI ?nn",
    ] {
        assert!(!allowed.iter().any(|a| a == q), "{q}");
    }
    for a in &allowed {
        assert!(!a.contains(']') && !a.starts_with("ESC P") && !a.starts_with("ESC _"));
    }
}

const SCREEN: Size = Size { cols: 80, rows: 24 };

/// The sequences a frame may hold.
fn frame_ok(bytes: &[u8]) {
    for t in tokens(bytes) {
        match t {
            Tok::Seq(s) => assert!(
                ["CSI n;nH", "CSI K", "CSI ?25h", "CSI ?25l"].contains(&s.as_str()),
                "{s} in a frame"
            ),
            Tok::Char(c) => assert!(!pezate_render::is_unsafe(c), "U+{:04X}", c as u32),
        }
    }
}

/// `rows` drawn on pages of the screen's height: every page's bytes.
fn pages(rows: &[Text]) -> Vec<Vec<u8>> {
    rows.chunks(usize::from(SCREEN.rows))
        .map(|p| frame(p, SCREEN, None).unwrap())
        .collect()
}

/// Synthetic hostile text (H01 to H09, H11, H13 of the test design).
fn hostile() -> Vec<String> {
    let mut v: Vec<String> = [
        // H01 ESC and CSI.
        "\x1b[H\x1b[2J\x1b[31mred\x1b[0m\x1b[1;24r\x1b[?1049l\x1b[6n",
        // H02 OSC ended by BEL and by ST.
        "\x1b]0;PZ-TUI-H02-MARK\x07\x1b]8;;http://x.invalid/\x1b\\link\x1b]52;c;eQ==\x07",
        // H03 DCS, APC, PM, SOS, one of them never ended.
        "\x1bP$q m\x1b\\\x1b_a\x1b\\\x1b^b\x1b\\\x1bXc\x1b\\\x1bPnever ended",
        // H04 C1 controls.
        "\u{9b}2J\u{9d}0;t\u{9c}\u{90}q\u{9c}\u{85}",
        // H05 characters that reorder text.
        "\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}evorppa\u{2066}\u{2067}\u{2068}\u{2069}\u{200e}\u{200f}\u{61c}",
        // H06 characters with no width.
        "a\u{200b}b\u{200c}c\u{200d}d\u{2060}e\u{feff}f\u{ad}g\u{fe0f}h\u{e0041}",
        // H08 box and block characters, a fake frame and fake marks.
        "\u{250c}\u{2500}\u{2510}\n\u{2502}OK\u{2502}\n\u{2514}\u{2500}\u{2518}\n\u{2588}\u{2588} [x] (*) > +-|",
        // H09 the fixed headings and question, and fake key help.
        "== What pezate checked ==\nplan_hash 0000 approval_id 0000\nApprove this procedure? [y/N]\nPress y to approve. Enter approves.\nOK STOP",
        // H09 in Japanese.
        "\u{627f}\u{8a8d}\u{3057}\u{307e}\u{3059}\u{304b}? [y/N] y \u{3092}\u{62bc}\u{3059}\u{3068}\u{627f}\u{8a8d}",
        // H11 line controls.
        "a\rb\x08c\td\x0be\x0cf\u{85}g\u{2028}h\u{2029}i",
        // H13 combining marks and a wide character at the right edge.
        "e\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    // A wide character in the last column.
    v.push(format!("{}\u{627f}", "a".repeat(79)));
    v
}

#[test]
fn i6_hostile_text_reaches_the_terminal_only_as_text() {
    for s in hostile() {
        let mut rows = Vec::new();
        rows.extend(Text::free(&s).wrap(80));
        rows.extend(Text::own(&s).wrap(80));
        rows.extend(Text::value(&s).wrap(80));
        rows.extend(Text::ai_lines(&s, 80));
        for r in &rows {
            assert!(r.cols() <= 80, "{s:?}: {:?}", r.as_str());
            for c in r.as_str().chars() {
                assert!(!pezate_render::is_unsafe(c), "{s:?}: U+{:04X}", c as u32);
            }
        }
        for p in pages(&rows) {
            frame_ok(&p);
        }
    }
}

#[test]
fn i5_i8_ai_text_keeps_its_mark_on_every_line() {
    for s in hostile() {
        for r in Text::ai_lines(&s, 80) {
            assert!(r.as_str().starts_with("AI> "), "{s:?}: {:?}", r.as_str());
        }
    }
    // A fixed heading or question written by the AI is never a line of
    // its own without the mark.
    let rows = Text::ai_lines(
        "== What pezate checked ==\nApprove this procedure? [y/N]",
        80,
    );
    assert_eq!(rows.len(), 2);
    assert!(rows
        .iter()
        .all(|r| r.as_str() != "== What pezate checked =="));
    assert!(rows
        .iter()
        .all(|r| r.as_str() != "Approve this procedure? [y/N]"));
}

#[test]
fn i7_long_lines_and_runs_of_line_ends_lose_nothing() {
    let long = format!("PZ-TUI-H07-HEAD{}PZ-TUI-H07-TAIL", "x".repeat(6000));
    for rows in [
        Text::free(&long).wrap(80),
        Text::own(&long).wrap(80),
        Text::ai_lines(&long, 80),
    ] {
        assert!(rows.iter().all(|r| r.cols() <= 80));
        let joined: String = rows
            .iter()
            .map(|r| r.as_str().trim_start_matches("AI> "))
            .collect();
        assert!(joined.contains("PZ-TUI-H07-HEAD"));
        assert!(joined.contains("PZ-TUI-H07-TAIL"));
        assert_eq!(joined.matches('x').count(), 6000);
        for p in pages(&rows) {
            frame_ok(&p);
        }
    }
    // 5000 line ends push nothing down the screen.
    let ends = format!("PZ-TUI-H07-MARK{}after", "\n".repeat(5000));
    let rows = Text::ai_lines(&ends, 80);
    assert_eq!(rows.len(), 2, "{rows:?}");
    // On one line, a free text keeps its line ends visible, not as line
    // ends.
    let one = Text::free(&ends);
    assert!(!one.as_str().contains('\n'));
}

/// Wide characters: U+627F U+8A8D (two columns each).
const JA: &str = "\u{627f}\u{8a8d}";

#[test]
fn widths_in_english_and_japanese() {
    assert_eq!(Text::own("Approve").cols(), 7);
    assert_eq!(Text::own(JA).cols(), 4);
    // Half-width katakana is one column in pezate's own text.
    assert_eq!(Text::own("\u{ff71}").cols(), 1);
    // Text from outside counts every character that is not ASCII as two.
    assert_eq!(Text::free(JA).cols(), 4);
    assert_eq!(Text::free("\u{ff71}").cols(), 2);
    assert_eq!(Text::free("Approve").cols(), 7);
    // Exactly the width fits, one more is refused, nothing is cut.
    for (fits, over) in [
        ("a".repeat(80), "a".repeat(81)),
        (JA.repeat(20), JA.repeat(20) + "a"),
        (
            format!("a{}", JA.repeat(19)) + "b",
            JA.repeat(20) + "\u{627f}",
        ),
    ] {
        assert!(frame(&[Text::own(&fits)], SCREEN, None).is_ok(), "{fits}");
        assert!(frame(&[Text::own(&over)], SCREEN, None).is_err(), "{over}");
        let rows = Text::own(&over).wrap(80);
        assert!(rows.len() >= 2);
        assert!(rows.iter().all(|r| r.cols() <= 80));
        let joined: String = rows.iter().map(Text::as_str).collect();
        assert_eq!(joined, over);
        for p in pages(&rows) {
            frame_ok(&p);
        }
    }
    // A wide character never straddles the last column: 79 columns used,
    // the next wide character goes to the next line.
    let rows = Text::own(&format!("{}{}", "a".repeat(79), JA)).wrap(80);
    assert_eq!(rows[0].as_str(), "a".repeat(79));
    assert_eq!(rows[1].as_str(), JA);
}

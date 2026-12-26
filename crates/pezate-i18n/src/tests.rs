// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the table reader, the lookup, the substitution and the width.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const TRANSLATED: [Lang; 6] = [Lang::Zh, Lang::Fr, Lang::De, Lang::Es, Lang::Ja, Lang::Ko];

#[test]
fn all_six_tables_parse() {
    for (i, source) in SOURCES.iter().enumerate() {
        let entries = parse(source).unwrap_or_else(|| panic!("table {i} does not parse"));
        assert!(entries.contains_key("entry.self_name"), "table {i}");
    }
    for lang in TRANSLATED {
        let table = Table::for_lang(lang);
        assert!(!table.is_empty(), "{lang:?}");
        assert!(table.get("entry.self_name").is_some(), "{lang:?}");
    }
}

#[test]
fn english_and_other_have_no_table() {
    for lang in [Lang::En, Lang::Other] {
        assert!(Table::for_lang(lang).is_empty());
        assert_eq!(tr(lang, "entry.self_name", "English"), "English");
    }
}

#[test]
fn the_tables_are_the_closed_list() {
    let with_table: Vec<Lang> = Lang::ALL
        .into_iter()
        .filter(|l| l.table_index().is_some())
        .collect();
    assert_eq!(with_table, TRANSLATED);
    let mut idx: Vec<usize> = TRANSLATED.iter().filter_map(|l| l.table_index()).collect();
    idx.sort_unstable();
    assert_eq!(idx, [0, 1, 2, 3, 4, 5]);
    for lang in Lang::ALL {
        assert_eq!(Lang::from_tag(lang.tag()), Some(lang));
    }
    for bad in ["", "EN", "ja_JP", "jp", "en ", "other2"] {
        assert_eq!(Lang::from_tag(bad), None, "{bad:?}");
    }
}

#[test]
fn table_sources_hold_no_forbidden_character() {
    for (i, source) in SOURCES.iter().enumerate() {
        for (n, line) in source.split('\n').enumerate() {
            for c in line.chars() {
                assert!(
                    !forbidden_char(c),
                    "table {i} line {}: U+{:04X}",
                    n + 1,
                    u32::from(c)
                );
            }
        }
        assert!(!source.contains('\r'), "table {i}");
        assert!(source.ends_with('\n'), "table {i}");
    }
}

#[test]
fn forbidden_characters() {
    let bad = [
        '\0', '\t', '\r', '\u{1B}', '\u{7F}', '\u{80}', '\u{9F}', '\u{85}', '\u{2028}', '\u{2029}',
        '\u{200B}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}', '\u{2060}',
        '\u{FEFF}', '\u{00AD}', '\u{061C}', '\u{2026}', '\u{203B}', '\u{00B7}', '\u{03B1}',
        '\u{0391}', '\u{2014}', '\u{201C}', '\u{2192}', '\u{25CB}', '\u{2605}',
    ];
    for c in bad {
        assert!(forbidden_char(c), "U+{:04X}", u32::from(c));
    }
    // Letters and punctuation the tables need.
    let good = [
        'a', 'Z', ' ', '.', '[', '/', '\u{00E9}', '\u{00E7}', '\u{00F1}', '\u{00FC}', '\u{00DF}',
        '\u{00AB}', '\u{00BB}', '\u{65E5}', '\u{3042}', '\u{D55C}', '\u{3001}', '\u{3002}',
        '\u{FF08}', '\u{FF1A}', '\u{300C}',
    ];
    for c in good {
        assert!(!forbidden_char(c), "U+{:04X}", u32::from(c));
    }
}

#[test]
fn a_good_table_parses() {
    let t = "# comment\n\nentry.a = Text {n} of {k}\nfront.b_2 = x\n";
    let e = parse(t).unwrap();
    assert_eq!(e.len(), 2);
    assert_eq!(e["entry.a"], "Text {n} of {k}");
    assert_eq!(e["front.b_2"], "x");
    // The text runs to the end of the line, " = " included.
    let e = parse("a = b = c").unwrap();
    assert_eq!(e["a"], "b = c");
    let long = format!("{} = x", "k".repeat(64));
    assert!(parse(&long).is_some());
}

#[test]
fn any_bad_line_drops_the_whole_table() {
    let ok = "entry.a = A\n";
    let bad_lines = [
        "entry.a = again",          // duplicate key
        "entry.b=B",                // no spaces around =
        "entry.b =B",               // one space only
        "entry.b = ",               // empty text
        " entry.b = B",             // leading space
        "Entry.b = B",              // upper case key
        "1entry = B",               // key starts with a digit
        "entry-b = B",              // bad key character
        "entry.b = a\tb",           // TAB
        "entry.b = a\rb",           // CR
        "entry.b = a\u{1B}[31mb",   // ESC
        "entry.b = a\u{85}b",       // C1
        "entry.b = a\u{2028}b",     // line separator
        "entry.b = a\u{202E}b",     // bidi override
        "entry.b = a\u{200B}b",     // zero width space
        "entry.b = a\u{2026}",      // ambiguous width
        "entry.b = {code",          // unclosed brace
        "entry.b = code}",          // lone closing brace
        "entry.b = {Code}",         // bad placeholder name
        "entry.b = {}",             // empty placeholder name
        "entry.b = {a b}",          // space in a placeholder
        "# comment with \u{202E}",  // forbidden character in a comment
        "text without a separator", // not an entry
    ];
    for bad in bad_lines {
        let t = format!("{ok}{bad}\nentry.c = C\n");
        assert!(parse(&t).is_none(), "{bad:?}");
    }
    let long = format!("{} = x", "k".repeat(65));
    assert!(parse(&long).is_none());
}

#[test]
fn a_dropped_table_falls_back_to_english() {
    let table = Table {
        entries: parse("entry.a = A\nentry.a = B\n").unwrap_or_default(),
    };
    assert!(table.is_empty());
    assert_eq!(table.tr("entry.a", "English A"), "English A");
}

#[test]
fn a_missing_key_falls_back_to_english() {
    let table = Table {
        entries: parse("entry.a = A\n").unwrap(),
    };
    assert_eq!(table.tr("entry.a", "English A"), "A");
    assert_eq!(table.tr("entry.b", "English B"), "English B");
    for lang in Lang::ALL {
        assert_eq!(tr(lang, "entry.no_such_key", "English"), "English");
    }
}

#[test]
fn substitution_is_a_single_pass() {
    let values = [("x", "{y}"), ("y", "Z")];
    assert_eq!(subst("a {x} b {y}", &values), "a {y} b Z");
    // A value is never read again, even when it forms a placeholder
    // together with the text after it.
    assert_eq!(subst("{x}{y}", &[("x", "{"), ("y", "y}")]), "{y}");
    assert_eq!(subst("{k}{k}", &[("k", "{k}")]), "{k}{k}");
}

#[test]
fn substitution_keeps_what_it_cannot_fill() {
    let values = [("n", "3")];
    assert_eq!(subst("Change {k} of {n}", &values), "Change {k} of 3");
    assert_eq!(subst("{ {n} }", &values), "{ 3 }");
    assert_eq!(subst("{n", &values), "{n");
    assert_eq!(subst("}{n}{", &values), "}3{");
    assert_eq!(subst("{N}", &[("N", "x")]), "{N}");
    assert_eq!(subst("", &values), "");
    assert_eq!(subst("no placeholder", &[]), "no placeholder");
}

#[test]
fn width_counts_wide_characters_as_two() {
    assert_eq!(width(""), 0);
    assert_eq!(width("Apply? [y/N]"), 12);
    // Latin letters with marks are narrow (or ambiguous, counted 1).
    assert_eq!(width("Fran\u{00E7}ais Espa\u{00F1}ol"), 16);
    // Kanji, hiragana, hangul: W.
    assert_eq!(width("\u{65E5}\u{672C}\u{8A9E}"), 6);
    assert_eq!(width("\u{3042}"), 2);
    assert_eq!(width("\u{D55C}\u{AD6D}\u{C5B4}"), 6);
    // Fullwidth forms: F. Halfwidth katakana: H, so 1.
    assert_eq!(width("\u{FF21}\u{FF08}"), 4);
    assert_eq!(width("\u{FF71}"), 1);
    // CJK punctuation and a plane 2 ideograph.
    assert_eq!(width("\u{3001}\u{3002}"), 4);
    assert_eq!(width("\u{20000}"), 2);
    // Hangul Jamo leading consonant (W), and the first code point after it.
    assert_eq!(width("\u{1100}"), 2);
    assert_eq!(width("\u{1160}"), 1);
    // Ambiguous: 1 here; the tables do not use them.
    assert_eq!(width("\u{2026}"), 1);
}

#[test]
fn wide_ranges_are_sorted_and_apart() {
    let r = ucd::WIDE_OR_FULLWIDTH;
    assert!(!r.is_empty());
    for &(lo, hi) in r {
        assert!(lo <= hi && hi <= 0x10FFFF, "{lo:X}-{hi:X}");
    }
    for w in r.windows(2) {
        assert!(w[0].1 + 1 < w[1].0, "{:X} {:X}", w[0].1, w[1].0);
    }
}

#[test]
fn ambiguous_list_is_sorted_and_apart() {
    for &(lo, hi) in AMBIGUOUS_WIDTH {
        assert!(lo <= hi);
        // None of them is wide: they would not be ambiguous.
        assert_eq!(char_width(lo), 1);
        assert_eq!(char_width(hi), 1);
    }
    for w in AMBIGUOUS_WIDTH.windows(2) {
        assert!(w[0].1 < w[1].0);
    }
}

#[test]
fn templates_match_whole_lines_only() {
    let m = |t, x| match_template(t, x);
    assert_eq!(
        m(
            "Group: {name} is in {g}; not changed.",
            "Group: ann is in adm; not changed."
        ),
        Some(vec![("name", "ann"), ("g", "adm")])
    );
    // The literal parts must all be there, the end included.
    assert_eq!(m("Code: {code}.", "Code: x"), None);
    assert_eq!(m("Code: {code}", "code: x"), None);
    assert_eq!(m("Code: {code}", "Code: "), None);
    // A template must start with text, or with a number.
    assert_eq!(m("{x} here", "AI> here"), None);
    assert_eq!(
        m("{n} changes, {m} marked.", "6 changes, 3 marked."),
        Some(vec![("n", "6"), ("m", "3")])
    );
    assert_eq!(
        m("{n} changes, {m} marked.", "AI> 6 changes, 3 marked."),
        None
    );
    assert_eq!(m("Try {k} of 3", "Try x of 3"), None);
    // Two placeholders next to each other never match.
    assert_eq!(m("a {x}{y}", "a bc"), None);
}

#[test]
fn a_line_is_translated_by_its_text_or_its_form() {
    let table = Table {
        entries: parse("t.a = A-tr\nt.b = B {v} tr\nt.c = C-tr\nt.n = {n} N-tr\n").unwrap(),
    };
    let keyed: &[(&str, &str)] = &[
        ("t.a", "Alpha."),
        ("t.b", "Beta {v} end."),
        ("t.c", "Gamma."),
        ("t.n", "{n} things."),
    ];
    let tr = |l: &str| tr_body(&table, keyed, l, true);
    assert_eq!(tr("Alpha.").as_deref(), Some("A-tr"));
    assert_eq!(tr("Beta x end.").as_deref(), Some("B x tr"));
    // A value that is itself one of the texts is translated too.
    assert_eq!(tr("Beta Gamma. end.").as_deref(), Some("B C-tr tr"));
    assert_eq!(tr("3 things.").as_deref(), Some("3 N-tr"));
    assert_eq!(tr("x things."), None);
    assert_eq!(tr("Alpha. "), None);
    assert_eq!(tr("AI> Alpha."), None);
    assert_eq!(tr(""), None);
}

#[test]
fn english_lines_are_returned_as_they_are() {
    let keyed: &[(&str, &str)] = &[("entry.self_name", "English")];
    for lang in [Lang::En, Lang::Other] {
        assert_eq!(tr_line(lang, keyed, "  English"), "  English");
        assert_eq!(tr_text(lang, keyed, "English\nx\n"), "English\nx\n");
    }
    // The indentation is kept around a translation.
    let ja = Table::for_lang(Lang::Ja).get("entry.self_name").unwrap();
    assert_eq!(tr_line(Lang::Ja, keyed, "  English"), format!("  {ja}"));
    assert_eq!(
        tr_text(Lang::Ja, keyed, "English\nAI> English\n"),
        format!("{ja}\nAI> English\n")
    );
}

#[test]
fn placeholders_are_listed_sorted() {
    assert_eq!(placeholders("{n} of {k}, {n}"), ["k", "n", "n"]);
    assert_eq!(placeholders("no {Bad} {}"), Vec::<&str>::new());
}

#[test]
fn check_keyed_finds_each_kind_of_error() {
    let bad: &[(&str, &str)] = &[("other.x", "AI> x"), ("other.x", "{v} x")];
    let e = check_keyed("other.", bad, &[]);
    assert!(e.iter().any(|x| x.contains("given twice")), "{e:?}");
    assert!(e.iter().any(|x| x.contains("starts with AI>")), "{e:?}");
    assert!(
        e.iter().any(|x| x.contains("must start with text")),
        "{e:?}"
    );
    assert!(e.iter().any(|x| x.contains("missing other.x")), "{e:?}");
}

#[test]
fn wrap_width_follows_a_narrow_terminal_down_to_the_minimum() {
    assert_eq!(wrap_width(None), WRAP_WIDTH);
    assert_eq!(wrap_width(Some(200)), 72);
    assert_eq!(wrap_width(Some(72)), 72);
    assert_eq!(wrap_width(Some(60)), 60);
    assert_eq!(wrap_width(Some(20)), WRAP_MIN);
}

#[test]
fn wrap_breaks_english_at_spaces_and_keeps_words_and_phrases_whole() {
    let line =
        "To configure by hand, edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply";
    let keep = ["sudo pezate-config-apply"];
    let lines = wrap(line, 40, &keep);
    assert_eq!(
        lines,
        [
            "To configure by hand, edit",
            "/etc/pezate/pezate.toml and run:",
            "sudo pezate-config-apply",
        ]
    );
    for l in &lines {
        assert!(width(l) <= 40, "{l}");
    }
    // A word wider than the width stays whole, on its own line.
    let long = format!("see https://{}/x now", "a".repeat(50));
    let lines = wrap(&long, 40, &[]);
    assert_eq!(lines.len(), 3);
    assert!(lines[1].starts_with("https://"));
    // Short lines, empty lines and a question's last space are kept.
    assert_eq!(wrap("Number: ", 40, &[]), ["Number: "]);
    assert_eq!(wrap("", 40, &[]), [""]);
    let q = wrap(
        "Send these facts? Press Enter or type y to send [Y/n/v]: ",
        30,
        &[],
    );
    assert!(q.last().unwrap().ends_with("[Y/n/v]: "), "{q:?}");
}

#[test]
fn wrap_keeps_the_indentation_and_hangs_past_a_list_mark() {
    let l = wrap(
        "  1) Protect-0 is a test machine where a problem affects nobody",
        30,
        &[],
    );
    assert_eq!(l[0], "  1) Protect-0 is a test");
    assert!(
        l[1..]
            .iter()
            .all(|x| x.starts_with("     ") && !x.starts_with("      ")),
        "{l:?}"
    );
    let l = wrap("  - one two three four five six seven", 20, &[]);
    assert!(
        l[1..]
            .iter()
            .all(|x| x.starts_with("    ") && !x.starts_with("     ")),
        "{l:?}"
    );
    let l = wrap("  Label [key]: a value that is long enough", 20, &[]);
    assert!(
        l[1..]
            .iter()
            .all(|x| x.starts_with("    ") && !x.starts_with("     ")),
        "{l:?}"
    );
    let l = wrap("    a note that is long enough to be broken", 20, &[]);
    assert!(
        l[1..]
            .iter()
            .all(|x| x.starts_with("    ") && !x.starts_with("     ")),
        "{l:?}"
    );
    let l = wrap("     what a choice is, long enough to be broken", 24, &[]);
    assert!(
        l[1..]
            .iter()
            .all(|x| x.starts_with("     ") && !x.starts_with("      ")),
        "{l:?}"
    );
    let l = wrap(
        "  [WIDEN]   lets pezate do more than now (for example)",
        30,
        &[],
    );
    assert!(
        l[1..]
            .iter()
            .all(|x| x.starts_with(&" ".repeat(12)) && !x.starts_with(&" ".repeat(13))),
        "{l:?}"
    );
    assert_eq!(
        wrap("Plain text that is broken here", 20, &[])[1],
        "broken here"
    );
}

#[test]
fn wrap_breaks_japanese_between_characters_counting_two_columns() {
    let ja = "\u{3053}\u{306e}\u{30b5}\u{30fc}\u{30d0}\u{30fc}\u{306e}\u{4fdd}\u{8b77}\u{30ec}\u{30d9}\u{30eb}\u{3002}\u{3053}\u{306e}\u{30d0}\u{30fc}\u{30b8}\u{30e7}\u{30f3}\u{306e} pezate \u{304c}\u{5909}\u{66f4}\u{3092}\u{5f53}\u{3066}\u{308b}\u{306e}\u{306f} Protect-0 \u{3068} Protect-1 \u{3060}\u{3051}\u{3067}\u{3059}\u{3002}";
    for w in [20, 30, 40, 72] {
        let lines = wrap(ja, w, &[]);
        for l in &lines {
            assert!(width(l) <= w, "{w}: {l}");
            let first = l.chars().next().unwrap();
            assert!(!NO_LINE_START.contains(first), "{w}: {l}");
            let last = l.chars().last().unwrap();
            assert!(!NO_LINE_END.contains(last), "{w}: {l}");
        }
        // Nothing is lost but the spaces at the breaks.
        let joined: String = lines.concat();
        assert_eq!(joined.replace(' ', ""), ja.replace(' ', ""), "{w}");
        assert!(lines.iter().any(|l| l.contains("Protect-0")));
    }
    // Korean is broken at its spaces only.
    let ko =
        "\u{c774} \u{c11c}\u{bc84}\u{c758} \u{bcf4}\u{d638} \u{c218}\u{c900}. \u{c774} \u{bc84}\u{c804}\u{c758} pezate\u{b294} Protect-0\u{acfc} Protect-1\u{c5d0}\u{c11c}\u{b9cc} \u{bcc0}\u{acbd}\u{c744} \u{c801}\u{c6a9}\u{d569}\u{b2c8}\u{b2e4}.";
    for l in wrap(ko, 30, &[]) {
        assert!(width(&l) <= 30, "{l}");
        assert!(ko.contains(l.as_str()), "{l}");
    }
}

#[test]
fn split_question_cuts_before_the_last_sentence() {
    assert_eq!(
        split_question("It asks twice. Press Enter to continue: "),
        Some(("It asks twice.", "Press Enter to continue: "))
    );
    assert_eq!(
        split_question("One. Two. Press Enter: "),
        Some(("One. Two.", "Press Enter: "))
    );
    // Japanese and Chinese end a sentence with a full-width full stop
    // and no space.
    assert_eq!(
        split_question("\u{4e8c}\u{56de}\u{3002}Enter: "),
        Some(("\u{4e8c}\u{56de}\u{3002}", "Enter: "))
    );
    // One sentence, a path or a version is not cut.
    assert_eq!(split_question("Press Enter to continue: "), None);
    assert_eq!(split_question("Edit ~/.config/x and press Enter: "), None);
    assert_eq!(split_question("Done. "), None);
    // Every root.key_ready text of the tables is cut, the words kept.
    for lang in Lang::ALL {
        for key in ["root.key_ready", "root.key_ready_typed"] {
            let Some(text) = Table::for_lang(lang).get(key) else {
                continue;
            };
            let (head, tail) = split_question(text).unwrap_or_else(|| panic!("{lang:?} {key}"));
            assert!(
                tail.ends_with(": ") || tail.ends_with("\u{ff1a} "),
                "{lang:?} {key}: {tail}"
            );
            assert!(tail.len() < head.len(), "{lang:?} {key}: {tail}");
            assert_eq!(
                format!("{head}{tail}").replace(' ', ""),
                text.replace(' ', ""),
                "{lang:?}"
            );
        }
    }
}

#[test]
fn is_keyed_knows_the_texts_and_their_templates() {
    let keyed = [
        ("x.a", "Write it? [Y/n]: "),
        ("x.b", "Level: {level} ({from})."),
    ];
    assert!(is_keyed(&keyed, "Write it? [Y/n]: "));
    assert!(is_keyed(&keyed, "    Level: Protect-1 (chosen)."));
    assert!(!is_keyed(&keyed, "~ allow.units \"a\" -> \"b\" [WIDEN]"));
    assert!(!is_keyed(&keyed, "Level: Protect-1"));
    assert!(!is_keyed(&keyed, ""));
}

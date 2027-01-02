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

/// A group translated into some languages only: those tables must have
/// its keys, the others none.
#[test]
fn check_keyed_in_checks_the_languages_given_and_no_others() {
    // The draw role's group is in Japanese only.
    let draw: &[(&str, &str)] = &[("draw.title", "Review and save")];
    let e = check_keyed_in("draw.", draw, &[], &[Lang::Ja]);
    assert!(
        e.iter()
            .any(|x| x.contains("draw.do_not_write is not a key")),
        "{e:?}"
    );
    assert!(!e.iter().any(|x| x.starts_with("zh:")), "{e:?}");
    // Asked of every language, the other tables miss it.
    let e = check_keyed_in("draw.", draw, &[], &Lang::ALL);
    assert!(e.iter().any(|x| x == "zh: missing draw.title"), "{e:?}");
    // A group none has yet: a table that has one is refused.
    let e = check_keyed_in("draw.", draw, &[], &[Lang::Zh]);
    assert!(
        e.iter()
            .any(|x| x.contains("ja: draw.title is not translated")),
        "{e:?}"
    );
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
            // A question answered by Enter alone ends with " > ".
            assert!(tail.ends_with(" > "), "{lang:?} {key}: {tail}");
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

fn locale(all: Option<&str>, messages: Option<&str>, lang: Option<&str>) -> Lang {
    Lang::from_locale(
        all.map(OsStr::new),
        messages.map(OsStr::new),
        lang.map(OsStr::new),
    )
}

/// POSIX Base Definitions 8.2: `LC_ALL`, then `LC_MESSAGES`, then
/// `LANG`; an empty value is the same as an unset one.
#[test]
fn the_locale_variables_are_read_in_the_posix_order() {
    let (fr, de, ko) = ("fr_FR.UTF-8", "de_DE.UTF-8", "ko_KR.UTF-8");
    assert_eq!(locale(Some(fr), Some(de), Some(ko)), Lang::Fr);
    assert_eq!(locale(Some(""), Some(de), Some(ko)), Lang::De);
    assert_eq!(locale(None, Some(de), Some(ko)), Lang::De);
    assert_eq!(locale(None, Some(""), Some(ko)), Lang::Ko);
    assert_eq!(locale(None, None, Some(ko)), Lang::Ko);
    assert_eq!(locale(None, None, None), Lang::En);
    assert_eq!(locale(Some(""), Some(""), Some("")), Lang::En);
    // The first value that is set decides alone: a later one is not
    // tried when the first gives English.
    assert_eq!(locale(Some("C"), Some(de), Some(ko)), Lang::En);
    assert_eq!(locale(Some("ja_JP.eucJP"), None, Some(ko)), Lang::En);
}

/// One value: UTF-8 locales only, by the first two letters.
#[test]
fn a_locale_value_chooses_a_table_or_english() {
    let one = |v: &str| locale(None, None, Some(v));
    for (value, want) in [
        ("zh_CN.UTF-8", Lang::Zh),
        ("zh_TW.UTF-8", Lang::Zh),
        ("fr_FR.UTF-8", Lang::Fr),
        ("fr_CA.utf8", Lang::Fr),
        ("de_DE.UTF-8", Lang::De),
        ("es_ES.UTF-8", Lang::Es),
        ("ja_JP.UTF-8", Lang::Ja),
        ("ja_JP.utf8", Lang::Ja),
        ("ja.UTF-8", Lang::Ja),
        ("ko_KR.UTF-8", Lang::Ko),
        ("en_US.UTF-8", Lang::En),
        ("C.UTF-8", Lang::En),
        ("it_IT.UTF-8", Lang::En),
        ("C", Lang::En),
        ("POSIX", Lang::En),
        ("ja", Lang::En),
        ("ja_JP", Lang::En),
        ("ja_JP.eucJP", Lang::En),
        ("ja_JP.utf-8", Lang::Ja),
        ("ja_JP.UTF8", Lang::Ja),
        ("ja_JP.Utf-8", Lang::Ja),
        ("ja_JP.UTF-8@cjknarrow", Lang::Ja),
        ("de_DE.UTF-8@euro", Lang::De),
        ("ko.utf8@x", Lang::Ko),
        ("de_DE@euro", Lang::En),
        ("ja@x.UTF-8", Lang::En),
        ("ja_JP.x.UTF-8", Lang::En),
        ("ja_JP.UTF_8", Lang::En),
        ("ja_JP.UTF--8", Lang::En),
        ("ja_JP.utf88", Lang::En),
        ("ja_JP.utf", Lang::En),
        ("ja_JP.ISO-8859-1", Lang::En),
        ("ja_JP.UTF-8 ", Lang::En),
        ("ja_JP.", Lang::En),
        ("JA_JP.UTF-8", Lang::En),
        (" ja_JP.UTF-8", Lang::En),
        (".UTF-8", Lang::En),
        ("j.utf8", Lang::En),
    ] {
        assert_eq!(one(value), want, "{value:?}");
    }
    // Never `other`: that is a choice of the setup menu only.
    assert_ne!(one("xx_XX.UTF-8"), Lang::Other);
}

/// Long, non-ASCII and non-UTF-8 values give English; nothing panics.
#[test]
fn a_locale_value_out_of_bounds_is_english() {
    use std::os::unix::ffi::OsStrExt;
    let fits = format!("ja{}.UTF-8", "x".repeat(LOCALE_MAX - 8));
    assert_eq!(fits.len(), LOCALE_MAX);
    assert_eq!(locale(None, None, Some(&fits)), Lang::Ja);
    let long = format!("ja{}.UTF-8", "x".repeat(LOCALE_MAX - 7));
    assert_eq!(locale(None, None, Some(&long)), Lang::En);
    assert_eq!(locale(None, None, Some("ja_\u{65e5}.UTF-8")), Lang::En);
    for raw in [&b"ja\xff.UTF-8"[..], b"\xe3.UTF-8", b"ja\0.UTF-8\xff"] {
        let v = OsStr::from_bytes(raw);
        assert_eq!(Lang::from_locale(Some(v), None, None), Lang::En, "{raw:?}");
    }
    // A NUL inside an ASCII value is still only a choice of table.
    let nul = OsStr::from_bytes(b"ja\0.UTF-8");
    assert_eq!(Lang::from_locale(None, None, Some(nul)), Lang::Ja);
}

fn charset(all: Option<&str>, messages: Option<&str>, lang: Option<&str>) -> LocaleCharset {
    locale_charset(
        all.map(OsStr::new),
        messages.map(OsStr::new),
        lang.map(OsStr::new),
    )
}

/// The character set of the deciding value: the same value and the same
/// UTF-8 test as `from_locale`.
#[test]
fn the_locale_charset_follows_the_deciding_value() {
    use LocaleCharset::{Other, Posix, Unset, Utf8};
    let iso = "en_US.ISO-8859-1";
    let ja = "ja_JP.UTF-8";
    for (all, messages, lang, want) in [
        (None, None, None, Unset),
        (Some(""), Some(""), Some(""), Unset),
        (None, None, Some("C"), Posix),
        (None, None, Some("POSIX"), Posix),
        (None, Some("POSIX"), Some(iso), Posix),
        (Some("C"), None, Some(ja), Posix),
        (None, None, Some(ja), Utf8),
        (None, None, Some("en_US.UTF-8"), Utf8),
        (None, None, Some("ja_JP.utf8"), Utf8),
        (None, None, Some("C.UTF-8"), Utf8),
        (None, None, Some(iso), Other),
        (None, None, Some("ja_JP.eucJP"), Other),
        (None, None, Some("ja_JP"), Other),
        (None, None, Some("ja_JP.UTF8"), Utf8),
        (None, None, Some("ja_JP.utf-8"), Utf8),
        (None, None, Some("en_US.UTF8"), Utf8),
        (None, None, Some("C.UTF8"), Utf8),
        (None, None, Some("C.utf-8"), Utf8),
        (None, None, Some("C.utf8"), Utf8),
        (None, None, Some("de_DE.UTF-8@euro"), Utf8),
        (None, None, Some("de_DE.ISO-8859-15@euro"), Other),
        (None, None, Some("de_DE@euro"), Other),
        (None, None, Some("ja@x.UTF-8"), Other),
        (None, None, Some("ja_JP.UTF_8"), Other),
        (None, None, Some("ja_JP.utf88"), Other),
        (None, None, Some("ja_JP.utf"), Other),
        (None, None, Some("ja_JP.UTF-8."), Other),
        (None, None, Some("c"), Other),
        (None, None, Some("POSIX "), Other),
        (Some(iso), None, Some(ja), Other),
        (Some(ja), None, Some(iso), Utf8),
        (None, Some(iso), Some(ja), Other),
        (None, Some(ja), Some(iso), Utf8),
        (Some(""), Some(iso), Some(ja), Other),
    ] {
        assert_eq!(
            charset(all, messages, lang),
            want,
            "{all:?} {messages:?} {lang:?}"
        );
        // A language other than English comes from UTF-8 values only.
        if want != Utf8 {
            assert_eq!(locale(all, messages, lang), Lang::En);
        }
    }
    let long = format!("ja{}.UTF-8", "x".repeat(LOCALE_MAX - 7));
    assert_eq!(charset(None, None, Some(&long)), Other);
    assert_eq!(charset(None, None, Some("ja_\u{65e5}.UTF-8")), Other);
    assert_eq!(
        locale_value(Some(OsStr::new("")), None, Some(OsStr::new(ja))),
        Some(OsStr::new(ja))
    );
    assert_eq!(locale_value(None, Some(OsStr::new("")), None), None);
}

/// The rule of `message_lang` in the install script, read from the
/// script itself: the same order of variables, the same codeset test
/// and the same six prefixes.
#[test]
fn from_locale_is_the_install_script_s_rule() {
    let script = include_str!("../../../packaging/install_pezate.sh");
    let body = script.split("message_lang() {").nth(1).unwrap();
    let body = body.split("\n}\n").next().unwrap();
    assert!(body.contains("loc=${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}"));
    assert!(body.contains("base=${loc%%@*}"));
    assert!(body.contains("*.*) codeset=${base#*.} ;;"));
    assert!(body.contains("[Uu][Tt][Ff]8 | [Uu][Tt][Ff]-8) ;;"));
    let mut prefixes = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        if let Some((pattern, say)) = line.split_once("*) say ") {
            let tag = say.trim_end_matches(" ;;");
            if !pattern.is_empty() {
                assert_eq!(pattern, tag, "{line}");
                prefixes.push(tag.to_string());
            }
        }
    }
    assert_eq!(prefixes, ["zh", "fr", "de", "es", "ja", "ko"]);
    for p in &prefixes {
        let want = Lang::from_tag(p).unwrap();
        assert_eq!(locale(None, None, Some(&format!("{p}_XX.UTF-8"))), want);
        assert_eq!(locale(None, None, Some(&format!("{p}.utf8"))), want);
        assert_eq!(locale(None, None, Some(&format!("{p}_XX.utf-8"))), want);
        assert_eq!(locale(None, None, Some(&format!("{p}_XX.UTF8@m"))), want);
        assert_eq!(
            locale(None, None, Some(&format!("{p}_XX@m.UTF-8"))),
            Lang::En
        );
        assert_eq!(locale(None, None, Some(&format!("{p}_XX.utf88"))), Lang::En);
        assert_eq!(locale(None, None, Some(&format!("{p}_XX"))), Lang::En);
    }
}

/// The flat form copies every value as it is, even one that equals a
/// fixed text; the nested form translates it.
#[test]
fn the_flat_form_never_translates_a_value() {
    let table = Table {
        entries: parse("t.a = A-tr\nt.b = B {v} tr\n").unwrap(),
    };
    let keyed: &[(&str, &str)] = &[("t.a", "Alpha."), ("t.b", "Beta {v} end.")];
    let flat = |l: &str| tr_body(&table, keyed, l, false);
    assert_eq!(flat("Alpha.").as_deref(), Some("A-tr"));
    assert_eq!(flat("Beta x end.").as_deref(), Some("B x tr"));
    assert_eq!(flat("Beta Alpha. end.").as_deref(), Some("B Alpha. tr"));
    assert_eq!(
        tr_body(&table, keyed, "Beta Alpha. end.", true).as_deref(),
        Some("B A-tr tr")
    );
}

/// With the built-in tables: English is returned as it is, the
/// indentation is kept, and a value equal to a fixed text stays English.
#[test]
fn flat_lines_with_the_built_in_tables() {
    let keyed: &[(&str, &str)] = &[
        ("entry.self_name", "English"),
        (
            "entry.not_started",
            "pezate: the setup did not start: {code}; to configure by hand, \
             edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply",
        ),
    ];
    let line = "pezate: the setup did not start: English; to configure by hand, \
                edit /etc/pezate/pezate.toml and run: sudo pezate-config-apply";
    for lang in [Lang::En, Lang::Other] {
        assert_eq!(tr_line_flat(lang, keyed, "  English"), "  English");
        assert_eq!(tr_text_flat(lang, keyed, "English\nx\n"), "English\nx\n");
        assert_eq!(tr_line_flat(lang, keyed, line), line);
    }
    let table = Table::for_lang(Lang::Ja);
    let own = table.get("entry.self_name").unwrap();
    let template = table.get("entry.not_started").unwrap();
    assert_eq!(
        tr_line_flat(Lang::Ja, keyed, "  English"),
        format!("  {own}")
    );
    assert_eq!(
        tr_text_flat(Lang::Ja, keyed, "English\nAI> English\n| English\n"),
        format!("{own}\nAI> English\n| English\n")
    );
    // The value "English" is a fixed text too: flat keeps it, nested
    // translates it.
    assert_eq!(
        tr_line_flat(Lang::Ja, keyed, line),
        subst(template, &[("code", "English")])
    );
    assert_eq!(
        tr_line(Lang::Ja, keyed, line),
        subst(template, &[("code", own)])
    );
}

/// No prefix starts with another, and each is a well-formed key head.
#[test]
fn the_prefixes_are_apart() {
    for (i, a) in PREFIXES.iter().enumerate() {
        assert!(a.ends_with('.') && a.len() > 1, "{a}");
        assert!(valid_key(a), "{a}");
        assert_eq!(a.matches('.').count(), 1, "{a}");
        for (j, b) in PREFIXES.iter().enumerate() {
            assert!(i == j || !a.starts_with(b), "{a} starts with {b}");
        }
    }
}

/// Every key of every table is under one of [`PREFIXES`].
#[test]
fn every_table_key_is_under_a_known_prefix() {
    for lang in TRANSLATED {
        for key in Table::for_lang(lang).keys() {
            assert_eq!(
                PREFIXES.iter().filter(|p| key.starts_with(*p)).count(),
                1,
                "{lang:?} {key}"
            );
        }
    }
}

/// No table text starts with the mark of the AI's explanation lines or
/// is spaces only, whichever group it belongs to.
#[test]
fn no_table_text_starts_with_the_reference_mark() {
    assert_eq!(REFERENCE_MARK, "|");
    for lang in TRANSLATED {
        let table = Table::for_lang(lang);
        for key in table.keys() {
            let text = table.get(key).unwrap();
            assert!(!text.trim_start().starts_with(REFERENCE_MARK), "{key}");
            assert!(!text.trim().is_empty(), "{lang:?} {key}");
        }
    }
}

#[test]
fn check_keyed_refuses_the_reference_mark_in_english() {
    let bad: &[(&str, &str)] = &[("other.x", "| x"), ("other.y", "  | y")];
    let e = check_keyed("other.", bad, &[]);
    assert_eq!(
        e.iter()
            .filter(|x| x.contains("English starts with |"))
            .count(),
        2,
        "{e:?}"
    );
}

/// A key line must be a key of the program, named once, and its
/// translation must start with the English text and go on with the
/// translation in parentheses.
#[test]
fn check_key_lines_finds_each_kind_of_error() {
    // "entry.self_name" is translated to each language's own name, which
    // does not start with "English" in any table.
    let keyed: &[(&str, &str)] = &[("entry.self_name", "English")];
    let e = check_key_lines(keyed, &["entry.self_name", "entry.nope"]);
    assert_eq!(
        e.iter()
            .filter(|x| x.contains("must start with the English text"))
            .count(),
        6,
        "{e:?}"
    );
    assert!(
        e.iter()
            .any(|x| x == "entry.nope: a key line that is not a key of the program"),
        "{e:?}"
    );
    // A key the tables do not have is reported once per table.
    let keyed: &[(&str, &str)] = &[("other.x", "x")];
    let e = check_key_lines(keyed, &["other.x"]);
    assert_eq!(
        e.iter().filter(|x| x.contains("missing other.x")).count(),
        6
    );
    // A key line named twice is reported, once.
    let keyed: &[(&str, &str)] = &[("entry.not_started", "pezate:")];
    let e = check_key_lines(keyed, &["entry.not_started", "entry.not_started"]);
    assert_eq!(
        e.iter()
            .filter(|x| *x == "entry.not_started: a key line given twice")
            .count(),
        1,
        "{e:?}"
    );
    assert!(check_key_lines(keyed, &[]).is_empty());
    // A translation that starts with the English text but does not go on
    // with parentheses: every table's "entry.not_started" starts with
    // "pezate:" and goes on with a sentence. (No table has a key line
    // yet, so the form that passes is kept by the test of key_line_form.)
    let e = check_key_lines(keyed, &["entry.not_started"]);
    assert_eq!(
        e.iter()
            .filter(|x| x.contains("must go on with the translation in parentheses"))
            .count(),
        6,
        "{e:?}"
    );
    assert_eq!(e.len(), 6, "{e:?}");
}

/// The form of a key line's translation: the English text, one space,
/// the translation in parentheses, and nothing else.
#[test]
fn key_line_form_is_english_then_the_translation_in_parentheses() {
    let en = "Protection level: {value}";
    assert!(key_line_form(en, "Protection level: {value} (x)"));
    assert!(key_line_form(en, "Protection level: {value} (a (b) c)"));
    for bad in [
        "Protection level: {value}",
        "Protection level: {value} ",
        "Protection level: {value} ()",
        "Protection level: {value} ( )",
        "Protection level: {value}(x)",
        "Protection level: {value} (x) y",
        "Protection level: {value} x",
        "Protection level: {value} ({value})",
        "Protection level: {value} (x{)",
        "Protection level: {value} (x})",
        "protection level: {value} (x)",
        "x Protection level: {value} (x)",
        " Protection level: {value} (x)",
        "Protection level: (x)",
        "",
    ] {
        assert!(!key_line_form(en, bad), "{bad:?}");
    }
    // Never a key line: an empty English text, or one that ends with a
    // space.
    assert!(!key_line_form("", " (x)"));
    assert!(!key_line_form("a ", "a  (x)"));
}

/// The Japanese table calls the AI part "AI \u{306e}\u{90e8}\u{54c1}",
/// never "AI \u{306e}\u{90e8}\u{5206}".
#[test]
fn the_japanese_table_calls_it_the_ai_part() {
    let table = parse(include_str!("../ja.txt")).unwrap();
    for (key, text) in &table {
        assert!(!text.contains("AI \u{306e}\u{90e8}\u{5206}"), "{key}");
    }
    let generic = table.get("root.ai_generic").unwrap();
    assert!(generic.contains("AI \u{306e}\u{90e8}\u{54c1}"), "{generic}");
}

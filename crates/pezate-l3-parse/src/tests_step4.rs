// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of command substitution, tests, arithmetic, the option-carrying
//! rule and the function assignment rule (step 4).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::parser::{parse_with, Options};
use super::tests_parse::{canon, canon_reason, reason};
use super::*;

const H: &str = CANON_HEADER;

// ---- command substitution ----

#[test]
fn substitution_quoted_or_not_is_one_tree() {
    let a = parse(b"x=\"$(id -u)\"\n").unwrap();
    let b = parse(b"x=$(id -u)\n").unwrap();
    assert_eq!(a, b);
    assert_eq!(canon("x=$(id -u)\n"), format!("{H}v1=\"$(id -u)\"\n"));
    assert_eq!(
        canon("f() { local y=\"$(cat -- \"$1\" | head -n 1; true)\"; }\n"),
        format!(
            "{H}readonly v2='1'\nf1() {{\n  local v1=\"$(cat -- \"${{1}}\" | head -n \"${{v2}}\"; true)\"\n}}\n"
        )
    );
}

#[test]
fn substitution_assignments_stay_inside() {
    canon("x=\"$(y=/etc; cat -- \"$y\")\"\n");
    assert_eq!(
        reason("x=\"$(y=/etc; true)\"\ncat -- \"$y\"\n"),
        Reason::UnknownVariable
    );
    // Inside a function, a plain assignment inside $(...) is in a subshell.
    canon("f() { local x=\"$(y=1; cat -- \"$y\")\"; }\n");
    // A function called inside $(...) is checked like any call.
    canon("f() { cat -- /etc/a; }\nx=\"$(f)\"\n");
    assert_eq!(
        reason("x=\"$(g)\"\ng() { true; }\n"),
        Reason::FunctionAfterUse
    );
    assert_eq!(reason("x=\"$(nosuch)\"\n"), Reason::UnknownCommand);
}

#[test]
fn substitution_placement() {
    for src in [
        "cat -- \"$(id -u)\"\n",
        "cat -- \"a$(id -u)\"\n",
        "x=\"a$(id -u)\"\n",
        "x=\"$(id -u)\"\"$(id -g)\"\n",
        "x=\"$(id -u)b\"\n",
        "cat -- a > \"$(id -u)\"\n",
        "case \"$(id -u)\" in esac\n",
        "for a in \"$(id -u)\"; do true; done\n",
        "[[ -f \"$(id -u)\" ]]\n",
        "[ -f \"$(id -u)\" ]\n",
        "[[ \"$(id -u)\" == \"0\" ]]\n",
        "sleep -- \"$((1 + 2))\"\n",
        "x=\"a$((1))\"\n",
        "cat --x=\"$(id)\"\n",
    ] {
        assert_eq!(reason(src), Reason::ExpansionPlacement, "{src:?}");
    }
    // Unquoted outside an assignment: as in step 2.
    assert_eq!(reason("cat -- $(id -u)\n"), Reason::UnquotedExpansion);
    assert_eq!(reason("sleep -- $((1))\n"), Reason::UnquotedExpansion);
    assert_eq!(reason("export TZ=\"$(id)\"\n"), Reason::ExpansionPlacement);
}

#[test]
fn substitution_commands() {
    for src in [
        "x=\"$(if true; then id; fi)\"\n",
        "x=\"$(while true; do id; done)\"\n",
        "x=\"$(for a in b; do id; done)\"\n",
        "x=\"$(exit 1)\"\n",
        "x=\"$(export LANG=C)\"\n",
        "f() { local x=\"$(local y=1)\"; }\n",
        "f() { local x=\"$(return 1)\"; }\n",
        "x=\"$(g() { true; })\"\n",
    ] {
        assert_eq!(reason(src), Reason::SubstitutionCommand, "{src:?}");
    }
    assert_eq!(reason("x=\"$()\"\n"), Reason::SyntaxError);
    assert_eq!(reason("x=\"$(set -euo pipefail)\"\n"), Reason::SetOptions);
    assert_eq!(reason("x=\"$({ id; })\"\n"), Reason::CommandGroup);
    assert_eq!(reason("x=\"$(eval id)\"\n"), Reason::ForbiddenCommand);
}

#[test]
fn depth_counts_substitutions_and_compounds_together() {
    // Nested substitutions, through assignments inside them.
    let nest = |n: usize| {
        let mut s = String::from("x=");
        for k in 1..n {
            s.push_str(&format!("\"$(y{k}="));
        }
        s.push_str("\"$(id)\"");
        for _ in 1..n {
            s.push_str("; true)\"");
        }
        s.push('\n');
        s
    };
    canon(&nest(MAX_DEPTH));
    assert_eq!(reason(&nest(MAX_DEPTH + 1)), Reason::TooDeep);
    // One compound level and MAX_DEPTH substitutions: too deep together.
    let opts = Options {
        limits: Limits {
            max_depth: 2,
            ..Limits::DEFAULT
        },
        ..Options::HUMAN
    };
    assert!(parse_with(b"if true; then x=\"$(id)\"; fi\n", &opts).is_ok());
    let e = parse_with(b"if true; then x=\"$(y=\"$(id)\"; id)\"; fi\n", &opts).unwrap_err();
    assert_eq!(e.reason, Reason::TooDeep);
    let e = parse_with(b"f() { if true; then local x=\"$(id)\"; fi; }\n", &opts).unwrap_err();
    assert_eq!(e.reason, Reason::TooDeep);
    // Groups and negations in tests and arithmetic count too.
    assert!(parse_with(b"[[ ( ( -f /a ) ) ]]\n", &opts).is_ok());
    let e = parse_with(b"[[ ( ( ( -f /a ) ) ) ]]\n", &opts).unwrap_err();
    assert_eq!(e.reason, Reason::TooDeep);
    let e = parse_with(b"[[ ! ! ! -f /a ]]\n", &opts).unwrap_err();
    assert_eq!(e.reason, Reason::TooDeep);
    assert!(parse_with(b"(( ((1)) ))\n", &opts).is_ok());
    let e = parse_with(b"(( (((1))) ))\n", &opts).unwrap_err();
    assert_eq!(e.reason, Reason::TooDeep);
    // Deep parentheses in a large input stop at the limit, not the stack.
    let deep = format!("(( {}1{} ))\n", "(".repeat(2000), ")".repeat(2000));
    assert_eq!(reason(&deep), Reason::TooDeep);
    let deep = format!("[[ {}-f /a{} ]]\n", "( ".repeat(1000), " )".repeat(1000));
    assert_eq!(reason(&deep), Reason::TooDeep);
    let deep = format!("[[ {}-f /a ]]\n", "! ".repeat(2000));
    assert_eq!(reason(&deep), Reason::TooDeep);
}

// ---- arithmetic ----

#[test]
fn arithmetic_layout() {
    assert_eq!(
        canon("n=1\nm=$((n+1))\n"),
        format!("{H}readonly v2='1'\nv1=\"${{v2}}\"\nv3=\"$(( v1 + 1 ))\"\n")
    );
    assert_eq!(
        canon("n=1\n((n>0))\n(( (n + 2) * -3 % 7 ))\n"),
        format!("{H}readonly v2='1'\nv1=\"${{v2}}\"\n(( v1 > 0 ))\n(( (v1 + 2) * -3 % 7 ))\n")
    );
    // Precedence and left association, without writing extra parentheses.
    let t = parse(b"x=$((1 + 2 * 3 - 4 / 2 < 5 == 1))\n").unwrap();
    let c = write_canon(&t).text;
    assert!(
        c.ends_with("v1=\"$(( 1 + 2 * 3 - 4 / 2 < 5 == 1 ))\"\n"),
        "{c}"
    );
    let Statement::List(a) = &t.body[0] else {
        panic!()
    };
    let Command::Assign(list) = &a.first.commands[0] else {
        panic!()
    };
    let [Part::Arith(ArithExpr::Binary(lhs, ArithOp::Eq, _))] = list[0].value.parts.as_slice()
    else {
        panic!("{:?}", list[0].value)
    };
    assert!(matches!(**lhs, ArithExpr::Binary(_, ArithOp::Lt, _)));
    // Every accepted operator round-trips.
    for op in ["+", "-", "*", "/", "%", "<", "<=", ">", ">=", "==", "!="] {
        canon(&format!("x=$((1 {op} 2))\n"));
    }
    canon("x=$((-1))\nx=$((+1))\nx=$((1 - -1))\nx=$((-(1)))\nx=$((0))\n");
}

#[test]
fn arithmetic_refused_or_unsupported() {
    for (src, want) in [
        ("x=$((16#ff))\n", Reason::ArithBase),
        ("x=$((2#101))\n", Reason::ArithBase),
        ("x=$((0x1f))\n", Reason::ArithBase),
        ("x=$((010))\n", Reason::ArithBase),
        ("x=$((1234567890123456789))\n", Reason::ArithBase),
        ("x=$((1e3))\n", Reason::ArithBase),
        ("n=1\nx=$((n#1))\n", Reason::ArithBase),
        ("f() { local x=$(($1 + 1)); }\n", Reason::ArithData),
        ("f() { local x=$((${1})); }\n", Reason::ArithData),
        ("f() { local x=$(($@)); }\n", Reason::ArithData),
        ("x=$(($(id -u) + 1))\n", Reason::ArithData),
        ("x=$((\"$(id -u)\"))\n", Reason::ArithOperand),
        ("x=$((1 + 'a'))\n", Reason::ArithOperand),
        ("x=$(($?))\n", Reason::ArithOperand),
        ("f() { local x=$(($#)); }\n", Reason::ArithOperand),
        ("n=1\nx=$(($n + 1))\n", Reason::ArithOperand),
        ("n=1\nx=$((${n}))\n", Reason::ArithOperand),
        ("n=1\n((n = 2))\n", Reason::ArithOperator),
        ("n=1\n((n += 2))\n", Reason::ArithOperator),
        ("n=1\n((n++))\n", Reason::ArithOperator),
        ("n=1\n((--n))\n", Reason::ArithOperator),
        ("x=$((1, 2))\n", Reason::ArithOperator),
        ("x=$((2 ** 3))\n", Reason::ArithOperator),
        ("x=$((1 ? 2 : 3))\n", Reason::ArithOperator),
        ("x=$((1 << 2))\n", Reason::ArithOperator),
        ("x=$((1 & 2))\n", Reason::ArithOperator),
        ("x=$((1 && 2))\n", Reason::ArithOperator),
        ("x=$((!1))\n", Reason::ArithOperator),
        ("x=$((~1))\n", Reason::ArithOperator),
        ("x=$((- -1))\n", Reason::ArithOperator),
        ("x=$((-+1))\n", Reason::ArithOperator),
        ("x=$((1 2))\n", Reason::SyntaxError),
        ("x=$(())\n", Reason::SyntaxError),
        ("x=$((1 +))\n", Reason::SyntaxError),
        ("x=$(((1))\n", Reason::SyntaxError),
        ("x=$((1", Reason::UnterminatedArithmetic),
        ("x=$((1)+2)\n", Reason::SyntaxError),
        ("x=$((1\n))\n", Reason::UnterminatedArithmetic),
        ("x=$((y))\n", Reason::UnknownVariable),
        ("x=$((Y))\n", Reason::UnknownVariable),
        ("x=$((a[1]))\n", Reason::Array),
        ("x=$((`id`))\n", Reason::Backquote),
        ("x=$[1]\n", Reason::Arithmetic),
        ("for ((;;)); do true; done\n", Reason::CStyleFor),
        ("n=1\n(( n )) > /tmp/x\n", Reason::RedirectPlacement),
        ("ls ((1))\n", Reason::SyntaxError),
    ] {
        assert_eq!(reason(src), want, "{src:?}");
        assert_eq!(want.kind(), Reason::from_code(want.code()).unwrap().kind());
    }
    assert_eq!(Reason::ArithData.kind(), Kind::Refused);
    assert_eq!(Reason::ArithBase.kind(), Kind::Refused);
}

#[test]
fn arithmetic_tracks_every_assignment() {
    // Integers, arithmetic results, $?, $# and copies of those.
    canon("a=1\nb=\"$a\"\nc=$((b + a))\nd=\"$?\"\n((c + d > 0))\n");
    canon("n=0\nwhile ((n < 3)); do n=$((n + 1)); done\n");
    canon("f() { local n=\"$#\"; ((n > 0)); }\n");
    // Copies in a cycle hold nothing else.
    canon("a=1\nb=\"$a\"\na=\"$b\"\n((a + b))\n");
    for src in [
        // A later assignment counts too: the rule does not follow the flow.
        "n=0\n((n < 3))\nn=\"$(cat -- /x)\"\n",
        "n=0\nwhile ((n < 3)); do n=\"$(cat -- /x)\"; done\n",
        // Through a copy.
        "a=\"$(cat -- /x)\"\nb=\"$a\"\n((b))\n",
        "a=1\nb=\"$a\"\na=x\n((b))\n",
        // A non-integer literal.
        "n=x\n((n))\n",
        "n='a[$(id)]'\n((n))\n",
        "n=010\n((n))\n",
        "n=' 1'\n((n))\n",
        // A parameter, a loop over data, several parts.
        "f() { local n=\"$1\"; ((n)); }\n",
        "f() { local n=''; for n in \"$@\"; do ((n)); done; }\n",
        "for n in 1 x; do ((n)); done\n",
        "a=1\nn=\"${a}0\"\n((n))\n",
        // An exported name holds text.
        "export LANG=C\nx=$((LANG))\n",
        // $name is refused, not only unsupported, when the value is data.
        "n=x\nx=$(($n))\n",
    ] {
        assert_eq!(reason(src), Reason::ArithData, "{src:?}");
    }
    canon("for n in 1 2 -3; do ((n)); done\n");
}

#[test]
fn let_stays_unsupported() {
    assert_eq!(reason("let x=1\n"), Reason::UnknownCommand);
    assert_eq!(reason("let 'x = 1'\n"), Reason::UnknownCommand);
}

#[test]
fn canon_reader_checks_arithmetic() {
    let ok = format!("{H}readonly v2='1'\nv1=\"${{v2}}\"\n(( v1 + 1 ))\n");
    assert!(parse_canon(ok.as_bytes(), &[]).is_ok());
    for bad in [
        format!("{H}readonly v2='1'\nv1=\"${{v2}}\"\n((v1 + 1))\n"),
        format!("{H}readonly v2='1'\nv1=\"${{v2}}\"\n(( v1+1 ))\n"),
        format!("{H}readonly v2='1'\nv1=\"${{v2}}\"\n(( (v1) ))\n").replace("(v1)", "( v1 )"),
        format!("{H}readonly v2='1'\nv1=\"${{v2}}\"\nv3=$(( v1 ))\n"),
        format!("{H}readonly v2='1'\nv1=\"${{v2}}\"\n(( v2 ))\n"),
    ] {
        assert_eq!(canon_reason(&bad), Reason::NotCanonical, "{bad:?}");
    }
}

// ---- tests ----

#[test]
fn test_layout() {
    assert_eq!(
        canon("x=a\n[[ -f /b || ! -d /a && ( -z \"$x\" ) ]]\n"),
        format!(
            "{H}readonly v2='a'\nreadonly v3='/b'\nreadonly v4='/a'\nv1=\"${{v2}}\"\n\
             [[ -f \"${{v3}}\" || ! -d \"${{v4}}\" && ( -z \"${{v1}}\" ) ]]\n"
        )
    );
    assert_eq!(
        canon("x=a\n[ \"$x\" != 'b' ]\ntest ! -e /a\n[ ! \"$x\" == \"$x\" ]\n"),
        format!(
            "{H}readonly v2='a'\nreadonly v3='b'\nreadonly v4='/a'\nv1=\"${{v2}}\"\n\
             [ \"${{v1}}\" != \"${{v3}}\" ]\ntest ! -e \"${{v4}}\"\n\
             [ ! \"${{v1}}\" == \"${{v1}}\" ]\n"
        )
    );
    for op in ["-z", "-n", "-e", "-f", "-d", "-r", "-s", "-L"] {
        canon(&format!("[[ {op} /a ]]\n[ {op} /a ]\ntest {op} /a\n"));
    }
    for op in ["-eq", "-ne", "-lt", "-le", "-gt", "-ge"] {
        canon(&format!(
            "n=1\n[[ \"$n\" {op} 2 ]]\n[ -1 {op} \"$n\" ]\ntest \"$?\" {op} 0\n"
        ));
    }
    // && binds tighter than ||; the tree keeps that without parentheses.
    let t = parse(b"[[ -f /a || -f /b && -f /c ]]\n").unwrap();
    let Statement::List(a) = &t.body[0] else {
        panic!()
    };
    let Command::Test(test) = &a.first.commands[0] else {
        panic!()
    };
    assert!(matches!(&test.expr, TestExpr::Or(_, r) if matches!(**r, TestExpr::And(..))));
    // In conditions, lists and loops.
    canon("if [[ -f /a ]] && test -d /b; then true; fi\nwhile [ -e /a ]; do sleep 1; done\n");
}

/// In `[[ ]]`, bash reads an unquoted left operand that spells one of its
/// unary operators as that operator (`[[ -x == 'b' ]]` is a syntax error
/// to bash), so it is refused; quoted, it is a plain string. `[` and `test`
/// take the middle of three arguments as the operator first, so there the
/// word stays an operand. Found by the bash differential test.
#[test]
fn double_test_left_operand_spelling_a_unary_operator() {
    for op in [
        "-a", "-b", "-c", "-d", "-e", "-f", "-g", "-h", "-k", "-p", "-r", "-s", "-t", "-u", "-w",
        "-x", "-O", "-G", "-L", "-S", "-N", "-o", "-v", "-R", "-z", "-n",
    ] {
        for cmp in ["==", "!="] {
            let src = format!("[[ {op} {cmp} 'b' ]]\n");
            assert_eq!(reason(&src), Reason::TestOperator, "{src:?}");
            let src = format!("[[ 'a' == 'a' && {op} {cmp} \"b\" ]]\n");
            assert_eq!(reason(&src), Reason::TestOperator, "{src:?}");
            for quoted in [format!("'{op}'"), format!("\"{op}\""), format!("{op}''")] {
                let src = format!("[[ {quoted} {cmp} 'b' ]]\n");
                assert!(parse(src.as_bytes()).is_ok(), "{src:?}");
            }
            let src = format!("[ {op} {cmp} 'b' ]\n");
            assert!(parse(src.as_bytes()).is_ok(), "{src:?}");
        }
    }
    // Words that only look like operators to the eye stay operands.
    for word in ["-q", "-X", "--", "-1", "-ef", "-nt", "-eq"] {
        let src = format!("[[ {word} == 'b' ]]\n");
        assert!(parse(src.as_bytes()).is_ok(), "{src:?}");
    }
}

#[test]
fn test_refused_or_unsupported() {
    for (src, want) in [
        ("x=a\n[[ $x == *glob* ]]\n", Reason::TestPattern),
        ("x=a\n[[ \"$x\" == a* ]]\n", Reason::TestPattern),
        ("x=a\n[[ \"$x\" == ?a ]]\n", Reason::TestPattern),
        ("x=a\n[[ \"$x\" == [ab] ]]\n", Reason::TestPattern),
        ("x=a\n[[ \"$x\" == abc ]]\n", Reason::TestPattern),
        ("x=a\n[[ \"$x\" == \"a\"b ]]\n", Reason::TestPattern),
        ("x=a\n[[ \"$x\" != $x ]]\n", Reason::TestPattern),
        ("x=a\n[[ \"$x\" == * ]]\n", Reason::TestPattern),
        ("x=a\n[ \"$x\" == a ]\n", Reason::TestPattern),
        ("x=a\n[[ \"$x\" =~ a ]]\n", Reason::TestOperator),
        ("x=a\n[[ \"$x\" < b ]]\n", Reason::TestOperator),
        ("x=a\n[[ \"$x\" > b ]]\n", Reason::TestOperator),
        ("x=a\n[[ \"$x\" = 'b' ]]\n", Reason::TestOperator),
        ("x=a\n[[ \"$x\" ]]\n", Reason::TestOperator),
        ("[[ /a -nt /b ]]\n", Reason::TestOperator),
        ("[[ -x /a ]]\n", Reason::TestOperator),
        ("[[ -w /a ]]\n", Reason::TestOperator),
        ("[[ -f /a -a -f /b ]]\n", Reason::TestOperator),
        ("[ -f /a -a -f /b ]\n", Reason::TestOperator),
        ("[ -f /a -o -f /b ]\n", Reason::TestOperator),
        // bash reads `[ (` as the start of a function definition.
        ("[ ( -f /a ) ]\n", Reason::SyntaxError),
        ("[ -f /a ] > /tmp/x\n", Reason::RedirectPlacement),
        ("[ a > b ]\n", Reason::TestOperator),
        ("test a\n", Reason::TestOperator),
        ("x=a\n[[ \"$x\" -eq 1 ]]\n", Reason::ArithData),
        ("[[ a -eq 1 ]]\n", Reason::ArithData),
        ("[[ 0x1 -eq 1 ]]\n", Reason::ArithBase),
        ("[[ 1 -eq '16#1' ]]\n", Reason::ArithBase),
        ("f() { [[ \"$1\" -eq 1 ]]; }\n", Reason::ArithData),
        ("f() { test \"$1\" -gt 0; }\n", Reason::ArithData),
        ("[[ ]]\n", Reason::SyntaxError),
        ("[ ]\n", Reason::SyntaxError),
        ("[ -f /a\n", Reason::SyntaxError),
        ("[[ -f /a\n]]\n", Reason::SyntaxError),
        ("[[ -f /a ]] > /tmp/x\n", Reason::RedirectPlacement),
        ("[[ ( -f /a ]]\n", Reason::SyntaxError),
        ("x=a\n[[ -f $x ]]\n", Reason::UnquotedExpansion),
        ("f() { [[ -f \"$@\" ]]; }\n", Reason::AllArgsWord),
        ("ls [[\n", Reason::ReservedWord),
    ] {
        assert_eq!(reason(src), want, "{src:?}");
    }
    assert_eq!(Reason::TestPattern.kind(), Kind::Refused);
}

// ---- values before -- ----

#[test]
fn runtime_values_before_double_dash() {
    for src in [
        "x='-rf'\nrm \"$x\"\n",
        "x=/a\nrm \"$x\"\n",
        "x=/a\nrm -f \"$x\" -- /b\n",
        "x=/a\nrm \"${x}/b\"\n",
        "f() { rm \"$1\"; }\n",
        "f() { rm \"${1}x\"; }\n",
        "f() { rm -f \"$@\"; }\n",
        "x=\"$(cat -- /a)\"\nrm \"$x\"\n",
        "x=/a\ncat \"$x\" -- /b\n",
        // systemctl: only a variable alone, only from literals not
        // starting with -.
        "u=\"$(cat -- /a)\"\nsystemctl restart \"$u\"\n",
        "u='-H'\nsystemctl restart \"$u\"\n",
        "u=a\nv=\"$u\"\nsystemctl restart \"$v\"\n",
        "u=a\nsystemctl restart \"$u.service\"\n",
        "f() { systemctl restart \"$1\"; }\n",
        "f() { local u=a; for u in \"$@\"; do systemctl restart \"$u\"; done; }\n",
        "u=a\nu=\"$(cat -- /x)\"\nsystemctl restart \"$u\"\n",
        "n=$((0 - 5))\napt-get install \"$n\"\n",
        "u=a\nchmod \"$u\" /a\n",
    ] {
        assert_eq!(reason(src), Reason::RuntimeValueBeforeOptions, "{src:?}");
    }
    for src in [
        "x=/a\nrm -- \"$x\"\n",
        "x=/a\nrm -f -- \"$x\" \"$x/b\"\n",
        "x=/a\ncat \"/b$x\"\n",
        "x=/a\nhead --lines=5 \"/b$x\"\n",
        "f() { rm -- \"$1\" \"$@\"; }\n",
        "f() { true; }\nx=/a\nf \"$x\" -x\n",
        "f() { return \"$?\"; }\nexit \"$?\"\n",
        "u=a.service\nsystemctl restart \"$u\"\n",
        "for u in a b 1; do systemctl restart \"$u\"; done\n",
        "if true; then u=a; else u=b; fi\nsystemctl restart \"$u\"\n",
        "p=app\napt-get install -y \"$p\"\napt install \"$p\"\ndnf install \"$p\"\n",
        "u=1\nsystemctl restart \"$u\"\n",
        "cat \"$?\"\n",
    ] {
        canon(src);
    }
}

// ---- assignments in functions ----

#[test]
fn functions_assign_only_locals() {
    for src in [
        "f() { x=1; }\n",
        "x=1\nf() { x=2; }\n",
        "f() { if true; then local x=1; fi; x=2; }\n",
        "f() { while true; do local x=1; done; x=2; }\n",
        "f() { for a in b; do true; done; }\n",
        "f() { local x=1; }\ng() { x=2; }\n",
        "f() { x=\"$(id)\"; }\n",
        "f() { n=$((1)); }\n",
    ] {
        assert_eq!(reason(src), Reason::OuterAssignment, "{src:?}");
    }
    canon("f() { local x=1; x=2; if true; then x=3; fi; }\n");
    canon("f() { if true; then local x=1; else local x=2; fi; x=3; }\n");
    canon("f() { local a=''; for a in b c; do true; done; }\n");
    canon("f() { local x=\"$(y=1; cat -- \"$y\")\"; }\n");
    // The review's example: the outer variable is no longer changed.
    assert_eq!(
        reason("x='/safe'\nf() { x='/etc'; }\nf\nrm -- \"${x}\"\n"),
        Reason::OuterAssignment
    );
}

#[test]
fn step4_reasons_have_stable_codes() {
    for (r, code, kind) in [
        (
            Reason::ExpansionPlacement,
            "expansion_placement",
            Kind::Unsupported,
        ),
        (
            Reason::SubstitutionCommand,
            "substitution_command",
            Kind::Unsupported,
        ),
        (Reason::TestOperator, "test_operator", Kind::Unsupported),
        (Reason::TestPattern, "test_pattern", Kind::Refused),
        (Reason::ArithOperator, "arith_operator", Kind::Unsupported),
        (Reason::ArithOperand, "arith_operand", Kind::Unsupported),
        (Reason::ArithBase, "arith_base", Kind::Refused),
        (Reason::ArithData, "arith_data", Kind::Refused),
        (
            Reason::UnterminatedArithmetic,
            "unterminated_arithmetic",
            Kind::Refused,
        ),
        (
            Reason::RuntimeValueBeforeOptions,
            "runtime_value_before_options",
            Kind::Refused,
        ),
        (
            Reason::OuterAssignment,
            "outer_assignment",
            Kind::Unsupported,
        ),
    ] {
        assert_eq!((r.code(), r.kind()), (code, kind));
    }
    // Appended after the step 3 codes.
    let all = Reason::ALL;
    let at = |r: Reason| all.iter().position(|x| *x == r).unwrap();
    assert!(at(Reason::AllArgsWord) < at(Reason::ExpansionPlacement));
    assert!(at(Reason::OuterAssignment) < at(Reason::ToolOption));
}

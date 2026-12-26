// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of compound commands and functions (step 3).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::parser::{parse_with, Options};
use super::tests_parse::{canon, canon_reason, reason};
use super::*;

const H: &str = CANON_HEADER;

// ---- the canonical layout ----

#[test]
fn if_elif_else_layout() {
    let c = canon(
        "if systemctl is-active app; then systemctl reload app\n\
         elif true; false\nthen\n  true\nelse true; fi\n",
    );
    assert_eq!(
        c,
        format!(
            "{H}readonly v1='is-active'\nreadonly v2='app'\nreadonly v3='reload'\n\
             if systemctl \"${{v1}}\" \"${{v2}}\"; then\n  systemctl \"${{v3}}\" \"${{v2}}\"\n\
             elif true; false; then\n  true\nelse\n  true\nfi\n"
        )
    );
    assert_eq!(
        canon("if ! true && false || true; then true; fi\n"),
        format!("{H}if ! true && false || true; then\n  true\nfi\n")
    );
}

#[test]
fn case_layout() {
    let c = canon("x=b\ncase \"$x\" in\n  a|'b c') true ;;\n  \"d\")\n    ;;\n  *) false\nesac\n");
    assert_eq!(
        c,
        format!(
            "{H}readonly v2='b'\nreadonly v3='a'\nreadonly v4='b c'\nreadonly v5='d'\n\
             v1=\"${{v2}}\"\ncase \"${{v1}}\" in\n  \"${{v3}}\" | \"${{v4}}\")\n    true\n    ;;\n\
             \x20 \"${{v5}}\")\n    ;;\n  *)\n    false\n    ;;\nesac\n"
        )
    );
    // A literal word, `fi;;` and an empty case.
    assert_eq!(
        canon("case abc in abc) if true; then true; fi;; esac\ncase x in esac\n"),
        format!(
            "{H}readonly v1='abc'\nreadonly v2='x'\ncase \"${{v1}}\" in\n  \"${{v1}}\")\n    \
             if true; then\n      true\n    fi\n    ;;\nesac\ncase \"${{v2}}\" in\nesac\n"
        )
    );
    // Text that looks like a glob is a literal when quoted.
    assert_eq!(
        canon("case x in '*.conf') true;; '*') true;; esac\n"),
        format!(
            "{H}readonly v1='x'\nreadonly v2='*.conf'\nreadonly v3='*'\ncase \"${{v1}}\" in\n  \
             \"${{v2}}\")\n    true\n    ;;\n  \"${{v3}}\")\n    true\n    ;;\nesac\n"
        )
    );
}

#[test]
fn loops_layout() {
    let c = canon("for unit in app.service 'b.service'; do\n  systemctl restart \"$unit\"\ndone\n");
    assert_eq!(
        c,
        format!(
            "{H}readonly v2='app.service'\nreadonly v3='b.service'\nreadonly v4='restart'\n\
             for v1 in \"${{v2}}\" \"${{v3}}\"; do\n  systemctl \"${{v4}}\" \"${{v1}}\"\ndone\n"
        )
    );
    assert_eq!(
        canon("for x in; do true; done\n"),
        format!("{H}for v1 in; do\n  true\ndone\n")
    );
    // `do` after the words without `;` is a word, as in bash.
    assert_eq!(
        canon("for x in a do; do true; done\n"),
        format!("{H}readonly v2='a'\nreadonly v3='do'\nfor v1 in \"${{v2}}\" \"${{v3}}\"; do\n  true\ndone\n")
    );
    assert_eq!(
        canon("while ! systemctl is-active app; do sleep 1; done\nuntil true\ndo\nfalse\ndone\n"),
        format!(
            "{H}readonly v1='is-active'\nreadonly v2='app'\nreadonly v3='1'\n\
             while ! systemctl \"${{v1}}\" \"${{v2}}\"; do\n  sleep \"${{v3}}\"\ndone\n\
             until true; do\n  false\ndone\n"
        )
    );
}

#[test]
fn nesting_is_indented_by_two() {
    let c = canon(
        "for a in x; do\nwhile true; do\nif true; then\ncase \"$a\" in x) true;; esac\nfi\ndone\ndone\n",
    );
    assert_eq!(
        c,
        format!(
            "{H}readonly v2='x'\nfor v1 in \"${{v2}}\"; do\n  while true; do\n    if true; then\n      \
             case \"${{v1}}\" in\n        \"${{v2}}\")\n          true\n          ;;\n      esac\n    \
             fi\n  done\ndone\n"
        )
    );
}

#[test]
fn functions_come_first_in_definition_order() {
    let c = canon(
        "dir=/opt/app\nrestart_app() {\n  chmod 0644 -- \"$1\"\n}\n\
         check() { cat -- \"$dir\" \"$@\"; }\nrestart_app /app\ncheck x\n",
    );
    assert_eq!(
        c,
        format!(
            "{H}readonly v1='0644'\nreadonly v3='/opt/app'\nreadonly v4='/app'\nreadonly v5='x'\n\
             f1() {{\n  chmod \"${{v1}}\" -- \"${{1}}\"\n}}\n\
             f2() {{\n  cat -- \"${{v2}}\" \"${{@}}\"\n}}\n\
             v2=\"${{v3}}\"\nf1 \"${{v4}}\"\nf2 \"${{v5}}\"\n"
        )
    );
    // The names of the input never appear.
    assert!(!c.contains("restart_app") && !c.contains("check") && !c.contains("dir"));
    let t = parse(b"b() { true; }\na() { b; }\na\n").unwrap();
    assert_eq!(t.functions.len(), 2);
    assert_eq!(t.functions[0].name, "b");
    assert_eq!(t.renumbered().functions[1].name, "f2");
}

#[test]
fn positional_parameters_return_and_status() {
    let c = canon(
        "f() {\n  local n=\"$#\" first=\"${1}\" second=\"$2\"\n  case \"$#\" in 0) return 1;; esac\n  \
         cat -- \"$first$9\" || return \"$?\"\n  return\n}\nf a\n",
    );
    assert_eq!(
        c,
        format!(
            "{H}readonly v4='0'\nreadonly v5='1'\nreadonly v6='a'\nf1() {{\n  \
             local v1=\"${{#}}\" v2=\"${{1}}\" v3=\"${{2}}\"\n  case \"${{#}}\" in\n    \"${{v4}}\")\n      \
             return \"${{v5}}\"\n      ;;\n  esac\n  cat -- \"${{v2}}${{9}}\" || return \"${{?}}\"\n  \
             return\n}}\nf1 \"${{v6}}\"\n"
        )
    );
    for (body, want) in [
        ("return 256", Reason::ReturnStatus),
        ("return x", Reason::ReturnStatus),
        ("return 1 2", Reason::ReturnStatus),
        ("return \"$1\"", Reason::ReturnStatus),
        ("cat $1", Reason::UnquotedExpansion),
        ("cat \"$10\"", Reason::AmbiguousPositional),
        ("cat \"${10}\"", Reason::PositionalOutOfRange),
        ("cat \"$0\"", Reason::SpecialParameter),
        ("cat \"$*\"", Reason::SpecialParameter),
    ] {
        let src = format!("f() {{\n  {body}\n}}\n");
        assert_eq!(reason(&src), want, "{src:?}");
    }
    for src in [
        "return 0\n",
        "if true; then return; fi\n",
        "cat \"$1\"\n",
        "cat \"$#\"\n",
        "for a in \"$@\"; do true; done\n",
        "while true; do local x=1; done\n",
    ] {
        assert_eq!(reason(src), Reason::OutsideFunction, "{src:?}");
    }
}

#[test]
fn all_args_only_as_a_whole_word() {
    canon(
        "f() { cat -- \"$@\"; local a=''; for a in x \"${@}\"; do cat -- \"$a\"; done; g \"$@\"; }\n\
         g() { true; }\n",
    );
    for body in [
        "cat \"x$@\"",
        "cat \"$@\"''",
        "cat ''\"$@\"",
        "cat \"$@\"\"$@\"",
        "cat \"$@$1\"",
        "cat --x=\"$@\"",
        "local x=1; x=\"$@\"",
        "local x=\"$@\"",
        "cat > \"$@\"",
        "case \"$@\" in esac",
    ] {
        let src = format!("f() {{\n  {body}\n}}\n");
        assert_eq!(reason(&src), Reason::AllArgsWord, "{src:?}");
    }
}

// ---- functions ----

#[test]
fn function_names() {
    for (src, want) in [
        ("-f() { true; }\n", Reason::BadFunctionName),
        ("a.b() { true; }\n", Reason::BadFunctionName),
        ("/bin/ls() { true; }\n", Reason::BadFunctionName),
        ("a-b() { true; }\n", Reason::BadFunctionName),
        ("a+b() { true; }\n", Reason::BadFunctionName),
        ("ls() { true; }\n", Reason::FunctionShadows),
        ("systemctl() { true; }\n", Reason::FunctionShadows),
        ("cd() { true; }\n", Reason::FunctionShadows),
        ("echo() { true; }\n", Reason::FunctionShadows),
        ("eval() { true; }\n", Reason::FunctionShadows),
        ("exit() { true; }\n", Reason::FunctionShadows),
        ("test() { true; }\n", Reason::FunctionShadows),
        ("sudo() { true; }\n", Reason::FunctionShadows),
        ("sed() { true; }\n", Reason::FunctionShadows),
        ("done() { true; }\n", Reason::FunctionShadows),
        ("Restart() { true; }\n", Reason::FunctionName),
        ("_f() { true; }\n", Reason::FunctionName),
        ("9f() { true; }\n", Reason::FunctionName),
        ("'f'() { true; }\n", Reason::FunctionName),
        ("f() true\n", Reason::FunctionBody),
        ("f() ( true )\n", Reason::FunctionBody),
        ("f() if true; then true; fi\n", Reason::FunctionBody),
        ("f() { }\n", Reason::SyntaxError),
        ("f() { true }\n", Reason::ReservedWord),
        ("f( ) { true; }\nf(\n", Reason::SyntaxError),
        ("function f { true; }\n", Reason::FunctionKeyword),
        ("function f() { true; }\n", Reason::FunctionKeyword),
        ("true && function f { true; }\n", Reason::FunctionKeyword),
    ] {
        assert_eq!(reason(src), want, "{src:?}");
    }
    let max = format!("a{}", "b".repeat(31));
    canon(&format!("{max}() {{ true; }}\n{max}\n"));
    let over = format!("a{}", "b".repeat(32));
    assert_eq!(
        reason(&format!("{over}() {{ true; }}\n")),
        Reason::FunctionName
    );
    // Spacing and a newline before the brace are accepted.
    canon("f ()\n{\n  true\n}\n");
}

#[test]
fn functions_are_defined_once_at_the_top_before_use() {
    for (src, want) in [
        ("f() { true; }\nf() { false; }\n", Reason::FunctionRedefined),
        ("f\nf() { true; }\n", Reason::FunctionAfterUse),
        (
            "if true; then f; fi\nf() { true; }\n",
            Reason::FunctionAfterUse,
        ),
        // A call reaches a function that is not defined yet.
        ("f() { g; }\nf\ng() { true; }\n", Reason::FunctionAfterUse),
        ("f() { g() { true; }; }\n", Reason::NestedFunction),
        ("if true; then f() { true; }; fi\n", Reason::NestedFunction),
        (
            "while true; do f() { true; }; done\n",
            Reason::NestedFunction,
        ),
        ("true && f() { true; }\n", Reason::CompoundPlacement),
        ("! f() { true; }\n", Reason::CompoundPlacement),
        ("f() { true; } > /tmp/x\n", Reason::CompoundPlacement),
        ("f() { true; } | cat\n", Reason::CompoundPlacement),
        // A call of something that is never defined.
        ("f() { nope; }\n", Reason::UnknownCommand),
    ] {
        assert_eq!(reason(src), want, "{src:?}");
    }
    // A function body may call a function defined later, if every call
    // outside functions comes after both.
    canon("f() { g x; }\ng() { cat -- \"$1\"; }\nf\n");
}

#[test]
fn recursion_is_refused() {
    for src in [
        "f() { f; }\n",
        "f() { if true; then f; fi; }\n",
        "f() { true | f; }\n",
        "f() { g; }\ng() { f; }\n",
        "f() { g; }\ng() { h; }\nh() { f; }\n",
        "a() { true; }\nf() { a; g; }\ng() { a; f; }\n",
    ] {
        assert_eq!(reason(src), Reason::Recursion, "{src:?}");
    }
    let e = parse(b"f() { g; }\ng() {\n  true\n  f\n}\n").unwrap_err();
    assert_eq!(
        (e.reason, e.pos.line, e.pos.column),
        (Reason::Recursion, 4, 3)
    );
    // Calling the same function twice is no cycle.
    canon("a() { true; }\nb() { a; a; }\nc() { a; b; }\nc\n");
}

#[test]
fn functions_are_capped() {
    let opts = Options {
        limits: Limits {
            max_functions: 2,
            ..Limits::DEFAULT
        },
        ..Options::HUMAN
    };
    assert!(parse_with(b"a() { true; }\nb() { true; }\n", &opts).is_ok());
    let e = parse_with(b"a() { true; }\nb() { true; }\nc() { true; }\n", &opts).unwrap_err();
    assert_eq!((e.reason, e.pos.line), (Reason::TooManyFunctions, 3));
    let mut src = String::new();
    for k in 0..MAX_FUNCTIONS {
        src.push_str(&format!("f{k}() {{ true; }}\n"));
    }
    assert!(parse(src.as_bytes()).is_ok());
    src.push_str("g() { true; }\n");
    assert_eq!(reason(&src), Reason::TooManyFunctions);
}

// ---- placement, depth and syntax ----

#[test]
fn compound_commands_stand_alone() {
    for src in [
        "true && if true; then true; fi\n",
        "true || while true; do true; done\n",
        "! if true; then true; fi\n",
        "true | for x in a; do true; done\n",
        "if true; then true; fi | cat\n",
        "if true; then true; fi && true\n",
        "while true; do true; done > /tmp/x\n",
        "for x in a; do true; done 2>&1\n",
        "case x in esac < /tmp/x\n",
        "if if true; then true; fi; then true; fi\n",
        "while for x in a; do true; done; do true; done\n",
        "if true; then true; fi <<'EOF'\nx\nEOF\n",
    ] {
        assert_eq!(reason(src), Reason::CompoundPlacement, "{src:?}");
    }
}

#[test]
fn compound_syntax() {
    for (src, want) in [
        ("if true; then true\n", Reason::SyntaxError),
        ("if true; then; true; fi\n", Reason::SyntaxError),
        ("if; then true; fi\n", Reason::SyntaxError),
        ("if then true; fi\n", Reason::SyntaxError),
        ("if true; then fi\n", Reason::SyntaxError),
        ("if true; then true; else fi\n", Reason::SyntaxError),
        ("if true; then true; fi x\n", Reason::SyntaxError),
        ("if true; then true; done\n", Reason::ReservedWord),
        ("while true; do done\n", Reason::SyntaxError),
        ("while true; done\n", Reason::ReservedWord),
        ("for x in a b\n", Reason::SyntaxError),
        ("for x in a; true; done\n", Reason::SyntaxError),
        ("for x; do true; done\n", Reason::ForWithoutIn),
        ("for x\ndo true; done\n", Reason::ForWithoutIn),
        ("for x do true; done\n", Reason::ForWithoutIn),
        (
            "for ((i = 0; i < 3; i++)); do true; done\n",
            Reason::CStyleFor,
        ),
        ("for((;;)); do true; done\n", Reason::CStyleFor),
        ("for X in a; do true; done\n", Reason::VariableName),
        ("for IFS in a; do true; done\n", Reason::DangerousAssignment),
        ("for 'x' in a; do true; done\n", Reason::VariableName),
        (
            "for x in a > /tmp/f; do true; done\n",
            Reason::RedirectPlacement,
        ),
        ("for x in *; do true; done\n", Reason::Glob),
        ("for x in a*; do true; done\n", Reason::Glob),
        (
            "x=1\nfor x in $x; do true; done\n",
            Reason::UnquotedExpansion,
        ),
        ("case x in a) true\n", Reason::SyntaxError),
        ("case x a) true;; esac\n", Reason::SyntaxError),
        ("case x in a true;; esac\n", Reason::SyntaxError),
        ("case x in a) true;;; esac\n", Reason::SyntaxError),
        ("case x in a) true;& esac\n", Reason::CaseFallthrough),
        ("case x in a) true;;& esac\n", Reason::CaseFallthrough),
        ("true;;\n", Reason::SyntaxError),
        ("if true; then true;; fi\n", Reason::SyntaxError),
        ("if true;; then true; fi\n", Reason::SyntaxError),
        ("done\n", Reason::ReservedWord),
        ("esac\n", Reason::ReservedWord),
        ("cat *)\n", Reason::Glob),
        ("*)\n", Reason::Glob),
        ("x=1 *)\n", Reason::Glob),
    ] {
        assert_eq!(reason(src), want, "{src:?}");
    }
}

#[test]
fn case_patterns() {
    for (src, want) in [
        ("case x in a*) true;; esac\n", Reason::Glob),
        ("case x in [ab]) true;; esac\n", Reason::Glob),
        ("case x in ?) true;; esac\n", Reason::Glob),
        ("x=1\ncase x in \"$x\") true;; esac\n", Reason::CasePattern),
        ("x=1\ncase x in \"a$x\") true;; esac\n", Reason::CasePattern),
        ("case x in (a) true;; esac\n", Reason::CasePattern),
        ("case x in *) true;; a) true;; esac\n", Reason::CasePattern),
        ("case x in a|*) true;; esac\n", Reason::CasePattern),
        ("case x in *|a) true;; esac\n", Reason::Glob),
        ("case x in * ) true;; esac\n", Reason::Glob),
        ("case x in \"$(id)\") true;; esac\n", Reason::CasePattern),
        (
            "case x in a) true;; esac | cat\n",
            Reason::CompoundPlacement,
        ),
    ] {
        assert_eq!(reason(src), want, "{src:?}");
    }
    // The case word: literals and quoted variables, as any value.
    canon("x=1\ncase \"x${x}\" in x1) true;; esac\n");
    assert_eq!(
        reason("x=1\ncase $x in a) true;; esac\n"),
        Reason::UnquotedExpansion
    );
}

#[test]
fn depth_is_capped() {
    let nest = |n: usize| {
        let mut s = String::new();
        for _ in 0..n {
            s.push_str("if true; then\n");
        }
        s.push_str("true\n");
        for _ in 0..n {
            s.push_str("fi\n");
        }
        s
    };
    canon(&nest(MAX_DEPTH));
    let e = parse(nest(MAX_DEPTH + 1).as_bytes()).unwrap_err();
    assert_eq!((e.reason, e.pos.line), (Reason::TooDeep, MAX_DEPTH + 1));
    // A function body counts as one level.
    let opts = Options {
        limits: Limits {
            max_depth: 2,
            ..Limits::DEFAULT
        },
        ..Options::HUMAN
    };
    assert!(parse_with(b"f() { if true; then true; fi; }\n", &opts).is_ok());
    let e = parse_with(
        b"f() { if true; then while true; do true; done; fi; }\n",
        &opts,
    )
    .unwrap_err();
    assert_eq!(e.reason, Reason::TooDeep);
    assert!(parse_with(b"while true; do case x in esac; done\n", &opts).is_ok());
    let e = parse_with(
        b"while true; do case x in a) for x in a; do true; done;; esac; done\n",
        &opts,
    )
    .unwrap_err();
    assert_eq!(e.reason, Reason::TooDeep);
}

#[test]
fn set_strict_only_at_the_top_level() {
    for src in [
        "if true; then set -euo pipefail; fi\n",
        "if set -euo pipefail; then true; fi\n",
        "while true; do set -euo pipefail; done\n",
        "f() { set -euo pipefail; }\n",
        "case x in a) set -euo pipefail;; esac\n",
    ] {
        assert_eq!(reason(src), Reason::SetOptions, "{src:?}");
    }
}

// ---- variables that are read ----

#[test]
fn reads_need_a_sure_assignment() {
    for src in [
        // A branch that may not run.
        "if true; then x=1; fi\ncat -- \"$x\"\n",
        "if true; then x=1; elif true; then x=2; fi\ncat -- \"$x\"\n",
        "if true; then x=1; else y=1; fi\ncat -- \"$x\"\n",
        "case a in a) x=1;; esac\ncat -- \"$x\"\n",
        "case a in a) x=1;; b) y=1;; *) x=1;; esac\ncat -- \"$y\"\n",
        // A loop body may not run; the loop variable is not kept.
        "while false; do x=1; done\ncat -- \"$x\"\n",
        "for a in; do x=1; done\ncat -- \"$x\"\n",
        "for a in b; do true; done\ncat -- \"$a\"\n",
        // Subshells of a pipeline, and lists that may stop early.
        "x=1 | true\ncat -- \"$x\"\n",
        "true | x=1\ncat -- \"$x\"\n",
        "x=1 | cat -- \"$x\"\n",
        "true && x=1\ncat -- \"$x\"\n",
        "true || x=1 && cat -- \"$x\"\n",
        "export LANG=C | true\ncat -- \"$LANG\"\n",
        // A body's assignments are not seen in the condition.
        "while cat -- \"$x\"; do x=1; done\n",
        // Locals and assignments in a function do not leak out.
        "f() { local x=1; }\nf\ncat -- \"$x\"\n",
        // A read before the assignment, in a loop.
        "for a in b; do cat -- \"$x\"; x=1; done\n",
    ] {
        assert_eq!(reason(src), Reason::UnknownVariable, "{src:?}");
    }
    for src in [
        "if true; then x=1; else x=2; fi\ncat -- \"$x\"\n",
        "if true; then x=1; elif true; then x=2; else x=3; fi\ncat -- \"$x\"\n",
        "if x=1; then true; fi\ncat -- \"$x\"\n",
        "if x=1; then y=1; elif z=1; then y=2; else y=\"$z\"; fi\ncat -- \"$x\" \"$y\"\n",
        "case a in a) x=1;; *) x=2;; esac\ncat -- \"$x\"\n",
        "while x=1; false; do true; done\ncat -- \"$x\"\n",
        "for a in b; do x=1; cat -- \"$x\" \"$a\"; done\n",
        "x=1 && cat -- \"$x\"\n",
        "! x=1\ncat -- \"$x\"\n",
    ] {
        canon(src);
    }
}

#[test]
fn function_needs_are_checked_at_each_call() {
    canon("f() { cat -- \"$x\"; }\nx=1\nf\n");
    canon("x=1\nf() { cat -- \"$x\"; }\nf\n");
    canon("f() { cat -- \"$x\"; }\ng() { f; }\nx=1\ng\n");
    // Defined but never called: the need is never checked.
    canon("f() { cat -- \"$x\"; }\n");
    // A function's own assignment before the read is fine; in a function
    // only locals may be assigned.
    canon("f() { local x=1; cat -- \"$x\"; }\nf\n");
    canon("f() { local x=1; x=2; cat -- \"$x\"; }\nf\n");
    assert_eq!(
        reason("f() { x=1; cat -- \"$x\"; }\nf\n"),
        Reason::OuterAssignment
    );
    for src in [
        "f() { cat -- \"$x\"; }\nf\nx=1\n",
        "f() { cat -- \"$x\"; }\nif true; then x=1; fi\nf\n",
        "f() { cat -- \"$x\"; }\ng() { f; }\ng\n",
        "f() { g; }\ng() { cat -- \"$x\"; }\nf\n",
        // Conservative: a caller's local does not count.
        "f() { cat -- \"$x\"; }\ng() { local x=1; f; }\ng\n",
        // Names the script cannot assign are never accepted.
        "f() { cat -- \"$HOME\"; }\n",
        "f() { cat -- \"$X\"; }\n",
    ] {
        assert_eq!(reason(src), Reason::UnknownVariable, "{src:?}");
    }
    // An exported name may be read once exported.
    canon("f() { cat -- \"$LANG\"; }\nexport LANG=C\nf\n");
}

// ---- the strict canonical reader ----

#[test]
fn canon_reader_checks_the_layout() {
    let good = canon(
        "f() { if true; then true; fi; }\nfor x in a; do case \"$x\" in a) f;; *) ;; esac; done\n",
    );
    assert!(parse_canon(good.as_bytes(), &[]).is_ok());
    let bad = [
        // Indentation.
        "if true; then\ntrue\nfi\n",
        "if true; then\n   true\nfi\n",
        "if true; then\n\ttrue\nfi\n",
        "f1() {\ntrue\n}\n",
        // Keywords on other lines.
        "if true\nthen\n  true\nfi\n",
        "if true; then true; fi\n",
        "while true\ndo\n  true\ndone\n",
        "if true\n  true; then\n  true\nfi\n",
        // A missing `;;`, or `;;` in the wrong place.
        "case \"${?}\" in\n  *)\n    true\nesac\n",
        "case \"${?}\" in\n  *)\n    true;;\nesac\n",
        "case \"${?}\" in\n  *) true\n    ;;\nesac\n",
        // Functions after the body, or not named in order.
        "true\nf1() {\n  true\n}\n",
        "f2() {\n  true\n}\n",
        "f1() {\n  true\n}\nf3() {\n  true\n}\n",
        // Spacing.
        "f1 () {\n  true\n}\n",
        "f1() {\n  true\n}\n\n",
    ];
    for body in bad {
        assert_eq!(
            canon_reason(&format!("{H}{body}")),
            Reason::NotCanonical,
            "{body:?}"
        );
    }
    // The value table comes before the functions.
    let src = format!("{H}f1() {{\n  true\n}}\nreadonly v1='a'\ncat \"${{v1}}\"\n");
    assert_eq!(canon_reason(&src), Reason::NotCanonical);
    let src = format!("{H}f1() {{\n  readonly v1='a'\n}}\n");
    assert_eq!(canon_reason(&src), Reason::NotCanonical);
}

#[test]
fn trees_are_stable() {
    let src = "f() {\n  local a=\"$1\"\n  local y=\"$a$z\"\n  cat -- \"$y\"\n}\nz=1\nf q\n";
    let t = parse(src.as_bytes()).unwrap();
    let r = t.renumbered();
    assert_eq!(r.renumbered(), r);
    assert_eq!(r.vars, ["v1", "v2", "v3"]);
    let c = write_canon(&t);
    assert_eq!(parse_canon(c.text.as_bytes(), &c.data).unwrap(), r);
}

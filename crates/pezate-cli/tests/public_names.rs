// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The public names in every sentence pezate shows: protection levels
//! are Protect-0 to Protect-3, the step kinds Level-A and Level-B, the
//! depths Depth-A to Depth-C. Read from the sources of every crate (not
//! their tests): each string literal with a space in it is a sentence.
//!
//! - `PL0` to `PL3` may stand in a sentence only as a configuration value
//!   in double quotes (`protection_level = \"PL1\"`); a literal without a
//!   space (a code such as `"PL2"`) is a value, not a sentence;
//! - `L2`, `L3` and `Stage 2` (the old names) never stand in a sentence;
//! - no literal is a machine word of before the rename (such as
//!   `script_steps_unsupported` or `no_script_steps`), and no step is
//!   written `"op":"l3"`.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

/// The words renamed in 2026-11, which no source may use again.
const OLD_WORDS: &[&str] = &[
    "script_steps_unsupported",
    "too_many_script_steps",
    "script_steps_not_run",
    "script_steps_disabled",
    "script_steps_not_yet_executable",
    "bad_script_step",
    "no_script_steps",
    "auto_script_step",
    "l3_disabled",
    "step_not_l3",
    "l3-canon/1",
    "l3-effects/1",
    "unit_action_not_in_l2",
    "l3.enabled",
    "l3.sources",
];

fn is_test_file(p: &Path) -> bool {
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
    // The executor's list of the words of before, which it reads only to
    // set aside a state saved before the rename.
    if name == "renamed.rs" && p.parent().is_some_and(|d| d.ends_with("pezate-exec/src")) {
        return true;
    }
    let in_tests = p.components().any(|c| c.as_os_str() == "tests");
    in_tests
        || name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name.starts_with("tests_")
        || name.contains("fuzz")
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "target" || n == "tests") {
                continue;
            }
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") && !is_test_file(&p) {
            out.push(p);
        }
    }
}

/// The text before the first `#[cfg(test)]` module.
fn without_test_module(text: &str) -> &str {
    let mut at = 0;
    while let Some(i) = text[at..].find("#[cfg(test)]") {
        let start = at + i;
        let rest = &text[start..];
        let head: String = rest.lines().take(4).collect::<Vec<_>>().join("\n");
        if head.contains("mod tests") || head.contains("mod test ") {
            return &text[..start];
        }
        at = start + 1;
    }
    text
}

/// The string literals of Rust source `text`, as written (escapes kept),
/// outside comments and character literals.
fn literals(text: &str) -> Vec<String> {
    let b: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        let next = b.get(i + 1).copied();
        if c == '/' && next == Some('/') {
            while i < b.len() && b[i] != '\n' {
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == '*' && b[i + 1] == '/') {
                i += 1;
            }
            i += 2;
        } else if c == 'r'
            && (next == Some('#') || next == Some('"'))
            && (i == 0 || !(b[i - 1].is_alphanumeric() || b[i - 1] == '_'))
        {
            let mut j = i + 1;
            let mut hashes = 0;
            while b.get(j) == Some(&'#') {
                hashes += 1;
                j += 1;
            }
            if b.get(j) != Some(&'"') {
                i += 1;
                continue;
            }
            j += 1;
            let start = j;
            let close: String = std::iter::once('"')
                .chain(std::iter::repeat_n('#', hashes))
                .collect();
            let close: Vec<char> = close.chars().collect();
            while j < b.len() && b[j..].iter().take(close.len()).ne(close.iter()) {
                j += 1;
            }
            out.push(b[start..j.min(b.len())].iter().collect());
            i = j + close.len();
        } else if c == '"' {
            let mut j = i + 1;
            let start = j;
            while j < b.len() && b[j] != '"' {
                if b[j] == '\\' {
                    j += 1;
                }
                j += 1;
            }
            out.push(b[start..j.min(b.len())].iter().collect());
            i = j + 1;
        } else if c == '\'' {
            // A character literal, or a lifetime.
            if next == Some('\\') {
                let mut j = i + 2;
                while j < b.len() && b[j] != '\'' {
                    j += 1;
                }
                i = j + 1;
            } else if b.get(i + 2) == Some(&'\'') {
                i += 3;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

/// Whether `s` has the word `w` with no letter, digit or `_` on either
/// side, at a place where `ok` does not allow it.
fn bad_word(s: &str, w: &str, ok: &dyn Fn(&str, &str) -> bool) -> bool {
    let mut from = 0;
    while let Some(i) = s[from..].find(w) {
        let at = from + i;
        let before = &s[..at];
        let after = &s[at + w.len()..];
        let edge = |c: Option<char>| c.is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        if edge(before.chars().last()) && edge(after.chars().next()) && !ok(before, after) {
            return true;
        }
        from = at + w.len();
    }
    false
}

fn all_literals() -> Vec<(PathBuf, String)> {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    sources(crates, &mut files);
    assert!(files.len() > 100, "{}", files.len());
    let mut out = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap();
        for l in literals(without_test_module(&text)) {
            out.push((f.clone(), l));
        }
    }
    out
}

#[test]
fn sentences_use_the_public_names() {
    // A configuration value in double quotes, escaped in the literal.
    let quoted = |before: &str, after: &str| before.ends_with("\\\"") && after.starts_with("\\\"");
    let never = |_: &str, _: &str| false;
    let mut bad = Vec::new();
    for (f, l) in all_literals() {
        if !l.contains(' ') {
            continue;
        }
        let level = ["PL0", "PL1", "PL2", "PL3"]
            .iter()
            .any(|w| bad_word(&l, w, &quoted));
        let kind = ["L2", "L3"].iter().any(|w| bad_word(&l, w, &never));
        if level || kind || l.contains("Stage 2") || l.contains("stage 2:") {
            bad.push(format!("{}: {l}", f.display()));
        }
    }
    assert!(
        bad.is_empty(),
        "old names in sentences:\n{}",
        bad.join("\n")
    );
}

#[test]
fn no_source_uses_a_renamed_machine_word() {
    let mut bad = Vec::new();
    for (f, l) in all_literals() {
        let old = OLD_WORDS
            .iter()
            .chain(pezate_exec::RENAMED_WORDS)
            .any(|w| bad_word(&l, w, &|_, _| false));
        if old || l.contains("\\\"op\\\":\\\"l3\\\"") || l.contains("\"op\":\"l3\"") {
            bad.push(format!("{}: {l}", f.display()));
        }
    }
    assert!(bad.is_empty(), "renamed words:\n{}", bad.join("\n"));
}

/// The check itself: it sees a sentence with an old name, and lets a
/// quoted configuration value and a bare code pass.
#[test]
fn the_check_finds_what_it_should() {
    let quoted = |before: &str, after: &str| before.ends_with("\\\"") && after.starts_with("\\\"");
    assert!(bad_word("declared PL3; pezate", "PL3", &quoted));
    assert!(!bad_word(
        "such as protection_level = \\\"PL1\\\", or",
        "PL1",
        &quoted
    ));
    assert!(!bad_word("Protect-3 only", "PL3", &quoted));
    assert!(!bad_word("NOT_PL0 here", "PL0", &quoted));
    assert_eq!(
        literals("let a = \"x y\"; // \"not this\"\nlet b = r#\"r \"q\" s\"#; let c = '\"';"),
        ["x y", "r \"q\" s"]
    );
    assert_eq!(
        without_test_module("a\n#[cfg(test)]\nmod tests {\nb\n}"),
        "a\n"
    );
}

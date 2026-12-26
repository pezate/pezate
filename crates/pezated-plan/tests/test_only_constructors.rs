// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The test bypasses of the HTTPS clients exist only in test builds.
//!
//! The HTTPS clients (the shared `https.rs` of the notifier, the fetcher
//! and the planner, and the clients built on it) have one way around their
//! checks: `for_test` constructors that trust a test CA, and the
//! `test_addrs` list that connects to a loopback test server without the
//! address check. If either were compiled into a normal build, a mistake or
//! a setting could turn the TLS and address checks off in an installed
//! program. Today each definition and each use carries `#[cfg(test)]`; no
//! feature gates them. This source-text test keeps it that way:
//!
//! - It walks every `.rs` file under `crates/*/src`. A file is test-only
//!   when its name ends in `tests.rs`, or when a parent declares it with
//!   `#[cfg(test)]` (`#[cfg(test)] mod name;`, with or without
//!   `#[path]`). Test-only files are skipped.
//! - In every other file, each word `for_test` or `test_addrs` outside a
//!   `//` comment must be inside an item that a `#[cfg(test)]` line
//!   gates. The gated item starts at the first line after the attribute
//!   that is not blank, a comment or another attribute, and ends at its
//!   first `;` or `,` outside brackets, or at the `}` that closes its first
//!   brace. A function (its first line holds `fn`) does not end at a
//!   comma, which its signature may hold in `Result<A, B>`. String and character literals are skipped when brackets are
//!   counted. An item that ends too early only makes the test stricter.
//! - The HTTPS module files (every `https.rs`, the planner's `chat.rs` and
//!   the AI client's `chat.rs` and `transport.rs`)
//!   contain no `cfg(feature` at all, and the `mod https` declarations
//!   carry no `cfg` attribute: no feature can change which checks are
//!   compiled.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const NAMES: &[&str] = &["for_test", "test_addrs"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// Every `.rs` file under `dir`, recursively, in a fixed order.
fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rs_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// Every `.rs` file under `crates/*/src`.
fn source_files() -> Vec<PathBuf> {
    let mut crates: Vec<_> = std::fs::read_dir(root().join("crates"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    crates.sort();
    let mut files = Vec::new();
    for c in crates {
        let src = c.join("src");
        if src.is_dir() {
            rs_files(&src, &mut files);
        }
    }
    files
}

/// The line without a trailing `//` comment. A `//` inside a basic string
/// (such as `"https://"`) does not start a comment.
fn code(line: &str) -> &str {
    let b = line.as_bytes();
    let mut in_str = false;
    let mut k = 0;
    while k < b.len() {
        match b[k] {
            b'\\' if in_str => k += 1,
            b'"' => in_str = !in_str,
            b'/' if !in_str && b.get(k + 1) == Some(&b'/') => return &line[..k],
            _ => {}
        }
        k += 1;
    }
    line
}

/// Whether `line` holds `word` as a whole identifier.
fn has_word(line: &str, word: &str) -> bool {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    line.match_indices(word).any(|(i, _)| {
        let before = line[..i].chars().next_back();
        let after = line[i + word.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// Whether the trimmed line is skipped when looking for the gated item.
fn is_filler(t: &str) -> bool {
    t.is_empty() || t.starts_with("//") || t.starts_with("#[")
}

/// For each line of `text`, whether a `#[cfg(test)]` line gates the item
/// it is in (see the module comment for the rule).
fn gated_lines(text: &str) -> Vec<bool> {
    let lines: Vec<&str> = text.lines().collect();
    let mut gated = vec![false; lines.len()];
    for (i, line) in lines.iter().enumerate() {
        if line.trim() != "#[cfg(test)]" {
            continue;
        }
        let Some(start) = (i + 1..lines.len()).find(|&j| !is_filler(lines[j].trim())) else {
            continue;
        };
        let end = item_end(&lines, start);
        for g in &mut gated[i..=end] {
            *g = true;
        }
    }
    gated
}

/// The last line of the item that starts at `lines[start]`.
fn item_end(lines: &[&str], start: usize) -> usize {
    // A function's signature may hold commas outside brackets (in
    // `Result<A, B>`); a function ends only at its body or a `;`.
    let is_fn = has_word(code(lines[start]), "fn");
    let mut depth = 0usize;
    for (j, line) in lines.iter().enumerate().skip(start) {
        let chars: Vec<char> = code(line).chars().collect();
        let mut k = 0;
        while k < chars.len() {
            match chars[k] {
                '"' => {
                    k += 1;
                    while k < chars.len() && chars[k] != '"' {
                        if chars[k] == '\\' {
                            k += 1;
                        }
                        k += 1;
                    }
                }
                // A character literal such as '{' or '\''; a lifetime has
                // no closing quote right after it.
                '\'' if chars.get(k + 2) == Some(&'\'') => k += 2,
                '\'' if chars.get(k + 1) == Some(&'\\') => {
                    k += 2;
                    while k < chars.len() && chars[k] != '\'' {
                        k += 1;
                    }
                }
                '(' | '[' | '{' => depth += 1,
                ')' | ']' => depth = depth.saturating_sub(1),
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return j;
                    }
                }
                ';' if depth == 0 => return j,
                ',' if depth == 0 && !is_fn => return j,
                _ => {}
            }
            k += 1;
        }
    }
    lines.len() - 1
}

/// The files that a parent declares with `#[cfg(test)] mod name;`.
fn cfg_test_modules(files: &[PathBuf]) -> BTreeSet<PathBuf> {
    let mut out = BTreeSet::new();
    for f in files {
        let text = std::fs::read_to_string(f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let dir = f.parent().unwrap();
        let stem = f.file_stem().unwrap().to_str().unwrap();
        let mod_rs = matches!(stem, "lib" | "main" | "mod");
        for (i, line) in lines.iter().enumerate() {
            if line.trim() != "#[cfg(test)]" {
                continue;
            }
            let mut path_attr = None;
            let mut j = i + 1;
            while j < lines.len() && is_filler(lines[j].trim()) {
                let t = lines[j].trim();
                if let Some(p) = t.strip_prefix("#[path = \"") {
                    path_attr = p.split('"').next().map(str::to_string);
                }
                j += 1;
            }
            let Some(item) = lines.get(j).map(|l| l.trim()) else {
                continue;
            };
            let item = item.strip_prefix("pub(crate) ").unwrap_or(item);
            let item = item.strip_prefix("pub ").unwrap_or(item);
            let Some(name) = item.strip_prefix("mod ").and_then(|r| r.strip_suffix(';')) else {
                continue;
            };
            let path = match path_attr {
                Some(p) => dir.join(p),
                None if mod_rs => dir.join(format!("{name}.rs")),
                None => dir.join(stem).join(format!("{name}.rs")),
            };
            if let Ok(p) = path.canonicalize() {
                out.insert(p);
            }
        }
    }
    out
}

fn is_test_file(f: &Path, declared: &BTreeSet<PathBuf>) -> bool {
    let name = f.file_name().unwrap().to_str().unwrap();
    name.ends_with("tests.rs") || declared.contains(&f.canonicalize().unwrap())
}

/// The uses of the names outside `#[cfg(test)]` items, as
/// `line number: line`.
fn ungated_uses(text: &str) -> Vec<String> {
    let gated = gated_lines(text);
    let mut bad = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let c = code(line);
        if NAMES.iter().any(|n| has_word(c, n)) && !gated[i] {
            bad.push(format!("{}: {}", i + 1, line.trim()));
        }
    }
    bad
}

#[test]
fn test_constructors_exist_only_under_cfg_test() {
    let root = root();
    let files = source_files();
    let declared = cfg_test_modules(&files);
    let mut bad = Vec::new();
    let mut gated_uses = 0;
    for f in &files {
        if is_test_file(f, &declared) {
            continue;
        }
        let text = std::fs::read_to_string(f).unwrap();
        for line in ungated_uses(&text) {
            bad.push(format!(
                "{}:{line}",
                f.strip_prefix(&root).unwrap().display()
            ));
        }
        gated_uses += text
            .lines()
            .filter(|l| NAMES.iter().any(|n| has_word(code(l), n)))
            .count();
    }
    assert!(
        bad.is_empty(),
        "for_test and test_addrs must be defined and used only under \
         #[cfg(test)] (or in test-only files): {bad:?}"
    );
    // The scan saw the real definitions, so a moved or renamed file cannot
    // make it pass quietly.
    assert!(gated_uses >= 5, "only {gated_uses} gated uses were found");
    let https = std::fs::read_to_string(root.join("crates/pezate-notify/src/https.rs")).unwrap();
    assert!(https.contains("pub fn for_test("));
    assert!(https.contains("test_addrs: Option<Vec<SocketAddr>>"));
    // The files the tests use the constructors in are known to be test-only.
    for f in [
        "crates/pezate-fetch/src/tests_osv.rs",
        "crates/pezated-plan/src/test_tls.rs",
        "crates/pezated-plan/src/ai_backend_tests.rs",
    ] {
        assert!(is_test_file(&root.join(f), &declared), "{f}");
    }
    assert!(!is_test_file(
        &root.join("crates/pezate-notify/src/https.rs"),
        &declared
    ));
}

#[test]
fn the_https_modules_have_no_feature_switches() {
    let root = root();
    let files = source_files();
    let mut modules: Vec<&PathBuf> = files
        .iter()
        .filter(|f| f.file_name().is_some_and(|n| n == "https.rs"))
        .collect();
    let chat = root.join("crates/pezated-plan/src/chat.rs");
    modules.push(&chat);
    let client_chat = root.join("crates/pezate-ai-client/src/chat.rs");
    modules.push(&client_chat);
    let client_transport = root.join("crates/pezate-ai-client/src/transport.rs");
    modules.push(&client_transport);
    assert!(modules.len() >= 5, "{modules:?}");
    for f in modules {
        let text = std::fs::read_to_string(f).unwrap();
        assert!(
            !text.contains("cfg(feature"),
            "{} must not switch its checks on a feature",
            f.strip_prefix(&root).unwrap().display()
        );
    }
    // The `mod https` declarations (some take the shared file with
    // `#[path]`) carry no cfg of any kind.
    let mut decls = 0;
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let t = line.trim();
            if t != "mod https;" && t != "pub mod https;" && t != "pub(crate) mod https;" {
                continue;
            }
            decls += 1;
            let mut j = i;
            while j > 0 && lines[j - 1].trim().starts_with("#[") {
                j -= 1;
                assert!(
                    !lines[j].contains("cfg"),
                    "{}:{}: mod https must not be behind a cfg",
                    f.strip_prefix(&root).unwrap().display(),
                    j + 1
                );
            }
        }
    }
    assert!(decls >= 4, "only {decls} mod https declarations were found");
}

/// The region rule itself, on small samples.
#[test]
fn the_scan_tells_gated_from_ungated_uses() {
    let ok = "\
struct C {
    #[cfg(test)]
    test_addrs: Option<Vec<u8>>,
}
impl C {
    /// Doc.
    #[cfg(test)]
    pub fn for_test(a: u8, b: u8) -> C {
        let s = \"}\";
        let c = '}';
        C { test_addrs: Some(vec![a, b]) }
    }
    #[cfg(test)]
    pub fn other(a: &u8, b: Vec<u8>) -> Result<C, E> {
        Ok(C { test_addrs: Some(b) })
    }
    fn go(&self) {
        #[cfg(test)]
        if let Some(a) = &self.test_addrs {
            return;
        }
        // for_test in a comment is fine.
    }
}
";
    assert_eq!(ungated_uses(ok), Vec::<String>::new());
    for bad in [
        "fn main() { let c = C::for_test(1, 2); }",
        "#[cfg(feature = \"x\")]\npub fn for_test() {}",
        "#[cfg(test)]\nfn a() {}\nfn b() { C::for_test(); }",
        "#[cfg(test)]\nconst A: u8 = 1;\nstruct C { test_addrs: u8 }",
        "#[cfg(not(test))]\nfn a() { C::for_test(); }",
    ] {
        assert_eq!(ungated_uses(bad).len(), 1, "{bad}");
    }
}

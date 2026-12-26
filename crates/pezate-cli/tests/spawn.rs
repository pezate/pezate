// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Where the `pezate` command may start another program.
//!
//! Outside tests, only three files may: `src/sign.rs` (`ssh-keygen -Y
//! sign`, the approval signature), `src/status/service.rs` (the read
//! only `systemctl show` of the executor's unit) and `src/setup_exec.rs`
//! (the one exec of sudo, or of the setup's root launcher, that replaces
//! the process). Every `.rs` file under
//! `src` is read at test time, so a new file is checked too. Test code
//! may start programs: a file's trailing `#[cfg(test)] mod tests { ... }`
//! block is skipped, and `src/tests.rs` is skipped while `src/lib.rs`
//! includes it only under `#[cfg(test)]`. So is a file that another file
//! includes only as its test module (`#[cfg(test)]`, `#[path = "..."]`,
//! `mod tests;`, such as `src/sign_tests.rs`).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

/// The files whose production code may start a program.
const ALLOWED: &[&str] = &["setup_exec.rs", "sign.rs", "status/service.rs"];

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        let t = std::fs::symlink_metadata(&p).unwrap().file_type();
        assert!(!t.is_symlink(), "a link under src: {}", p.display());
        if t.is_dir() {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The text of `file` without its trailing test module: everything
/// before the `#[cfg(test)]` that opens a column-0 `mod tests {` which
/// runs to the end of the file (every later line indented or empty, and
/// the last one `}`). Without such a module, the whole text.
fn production(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    for (i, l) in lines.iter().enumerate() {
        if *l != "mod tests {" {
            continue;
        }
        // The attributes right above it must include #[cfg(test)].
        let mut start = i;
        let mut cfg_test = false;
        while start > 0 && lines[start - 1].starts_with("#[") {
            start -= 1;
            cfg_test |= lines[start] == "#[cfg(test)]";
        }
        let rest = &lines[i + 1..];
        let last = rest.iter().rposition(|l| !l.is_empty());
        let to_end = last.is_some_and(|n| {
            rest[n] == "}"
                && rest[..n]
                    .iter()
                    .all(|l| l.is_empty() || l.starts_with(char::is_whitespace))
        });
        if cfg_test && to_end {
            return lines[..start].join("\n");
        }
    }
    text.to_string()
}

/// Whether `text` names `std::process::Command`, in any of the usual
/// spellings, including a grouped `use std::process::{..., Command}`.
fn names_command(text: &str) -> bool {
    if text.contains("Command::new") || text.contains("process::Command") {
        return true;
    }
    text.match_indices("process::{").any(|(i, m)| {
        let group = &text[i + m.len()..];
        let group = group.split('}').next().unwrap_or("");
        group
            .split(|c: char| c == ',' || c.is_whitespace())
            .any(|w| w == "Command" || w.starts_with("Command "))
    })
}

/// The files included by another file of `files` only as its test
/// module: the three lines `#[cfg(test)]`, `#[path = "<name>"]` and
/// `mod tests;`, `<name>` beside that file.
fn test_modules(root: &Path, files: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(f).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for w in lines.windows(3) {
            let name = w[1]
                .strip_prefix("#[path = \"")
                .and_then(|r| r.strip_suffix("\"]"));
            if let (["#[cfg(test)]", _, "mod tests;"], Some(name)) = (w, name) {
                if !name.contains('/') {
                    out.push(f.parent().unwrap_or(root).join(name));
                }
            }
        }
    }
    out
}

#[test]
fn only_the_listed_files_start_programs() {
    let root = src();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    files.sort();
    assert!(files.len() > 5, "src was not found: {}", root.display());
    let lib = std::fs::read_to_string(root.join("lib.rs")).unwrap();
    let tests_only = lib.contains("#[cfg(test)]\nmod tests;");
    let test_modules = test_modules(&root, &files);
    let mut seen = Vec::new();
    for f in &files {
        if test_modules.contains(f) {
            continue;
        }
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel == "tests.rs" && tests_only {
            continue;
        }
        let text = std::fs::read_to_string(f).unwrap();
        let prod = production(&text);
        if names_command(&prod) {
            assert!(
                ALLOWED.contains(&rel.as_str()),
                "src/{rel} starts a program outside tests; only {ALLOWED:?} may"
            );
            seen.push(rel);
        }
    }
    // The allowed files still exist and still do it (a stale list would
    // allow a new file under an old name).
    assert_eq!(seen, ALLOWED, "update ALLOWED");
}

#[test]
fn the_checks_find_what_they_should() {
    for t in [
        "let c = std::process::Command::new(\"x\");",
        "use std::process::Command;",
        "use std::process::{Command, Stdio};",
        "use std::process::{\n    Stdio,\n    Command,\n};",
        "Command::new(p)",
    ] {
        assert!(names_command(t), "{t}");
    }
    for t in [
        "use std::process::ExitCode;",
        "use std::process::{ExitCode, Stdio};",
        "std::process::id()",
    ] {
        assert!(!names_command(t), "{t}");
    }
    let file = "fn a() {}\n\n#[cfg(test)]\n#[allow(x)]\nmod tests {\n    fn b() { Command::new(\"y\"); }\n}\n";
    assert_eq!(production(file), "fn a() {}\n");
    // A test module that is not last is not skipped.
    let file = "#[cfg(test)]\nmod tests {\n    fn b() {}\n}\nfn c() { Command::new(\"z\"); }\n";
    assert!(names_command(&production(file)));
    // A module without #[cfg(test)] is not skipped.
    let file = "mod tests {\n    fn b() { Command::new(\"y\"); }\n}\n";
    assert!(names_command(&production(file)));
}

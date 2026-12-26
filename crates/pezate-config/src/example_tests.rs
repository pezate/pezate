// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of `pezate.toml.example`, the example configuration that the
//! package installs as `/etc/pezate/pezate.toml` on first install.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const EXAMPLE: &str = include_str!("../../../packaging/pezate.toml.example");

/// The key of `key = value`, if `s` is of that form.
fn key_of(s: &str) -> Option<&str> {
    let (key, _) = s.split_once(" = ")?;
    let ok = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    ok.then_some(key)
}

/// The key of a shown default, `# key = value`.
fn shown_key(line: &str) -> Option<&str> {
    key_of(line.strip_prefix("# ")?)
}

/// The key of an example, `# Example: key = value`.
fn example_key(line: &str) -> Option<&str> {
    key_of(line.strip_prefix("# Example: ")?)
}

/// The keys that have no value meaning the default, so they are shown
/// only as an example.
const NO_SHOWN_DEFAULT: &[&str] = &[
    "ai.provider",
    "ai.endpoint",
    "ai.ca_file",
    "ai.language_name",
    "repositories.official",
    "host.protection_level",
];

/// The example with every shown default uncommented, and the number of
/// keys uncommented. A value that opens an array at the end of its line
/// takes the following comment lines with it, up to and including `# ]`.
fn uncommented(text: &str) -> (String, usize) {
    let mut out = String::new();
    let mut count = 0;
    let mut in_array = false;
    for line in text.lines() {
        if in_array {
            let inner = line.strip_prefix("# ").expect("array line");
            out.push_str(inner);
            in_array = inner != "]";
        } else if shown_key(line).is_some() {
            let rest = &line[2..];
            out.push_str(rest);
            count += 1;
            in_array = rest.ends_with('[');
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    assert!(!in_array, "unclosed array");
    (out, count)
}

/// The sections of the example: `(table, lines)`.
fn sections(text: &str) -> Vec<(&str, Vec<&str>)> {
    let mut out: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in text.lines() {
        if let Some(t) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push((t, Vec::new()));
        } else if let Some((_, lines)) = out.last_mut() {
            lines.push(line);
        }
    }
    out
}

#[test]
fn example_parses_to_the_defaults() {
    let defaults = parse(b"").unwrap();
    assert_eq!(parse(EXAMPLE.as_bytes()).unwrap(), defaults);
    assert_eq!(
        parse_for(EXAMPLE.as_bytes(), Format::Rpm).unwrap(),
        parse_for(b"", Format::Rpm).unwrap()
    );
}

/// The example names no replaced key, and never selects
/// `backend = "none"`: neither as written nor with every shown default
/// uncommented: `none` must be an explicit choice, never an example's.
#[test]
fn example_has_no_replaced_key_and_keeps_snapper() {
    for (field, _) in REPLACED_KEYS {
        let (_, key) = field.split_once('.').expect("table.key");
        assert!(!EXAMPLE.contains(key), "{field}");
    }
    assert_eq!(
        parse(EXAMPLE.as_bytes()).unwrap().snapshot.backend,
        SnapshotBackend::Snapper
    );
    let (text, _) = uncommented(EXAMPLE);
    assert_eq!(
        parse(text.as_bytes()).unwrap().snapshot.backend,
        SnapshotBackend::Snapper
    );
    assert!(!text.contains("backend = \"none\""), "{text}");
}

/// A configuration copied from the example declares no protection level,
/// as written and with every shown default uncommented: a copied example
/// never makes a host one where pezate applies changes.
#[test]
fn a_copied_example_is_not_declared() {
    let (text, _) = uncommented(EXAMPLE);
    for t in [EXAMPLE, text.as_str()] {
        let c = parse(t.as_bytes()).unwrap();
        assert_eq!(c.host.protection_level, Declaration::NotDeclared);
        assert!(!c.host.protection_level.applies());
        assert_eq!(c.host.protection_level.code(), "not_declared");
        let (d, found) = parse_dropping_replaced(t.as_bytes()).unwrap();
        assert_eq!(d, c);
        assert!(found.is_empty());
    }
}

/// The `[snapshot]` comment names every restore method, `diff-backup`
/// too, and still shows `snapper` as the only default.
#[test]
fn snapshot_section_names_every_backend() {
    let (_, lines) = sections(EXAMPLE)
        .into_iter()
        .find(|(t, _)| *t == "snapshot")
        .expect("[snapshot]");
    let text = lines.join("\n");
    for v in ["\"snapper\"", "\"diff-backup\"", "\"none\""] {
        assert!(text.contains(v), "{v}");
    }
    assert!(text.contains("Protect-0"));
    assert!(text.contains("diff_backup_chosen_over_snapshot"));
    let backend: Vec<&&str> = lines
        .iter()
        .filter(|l| shown_key(l) == Some("backend"))
        .collect();
    assert_eq!(backend, [&"# backend = \"snapper\""]);
}

/// The `[level_b]` comment says that this version never runs Level-B
/// steps, whatever the setting says: the planner does not send them and
/// the executor refuses a plan that has one. It does not call Level-B on
/// by default, and still shows the `enabled` default.
#[test]
fn level_b_section_says_steps_are_not_run() {
    let (_, lines) = sections(EXAMPLE)
        .into_iter()
        .find(|(t, _)| *t == "level_b")
        .expect("[level_b]");
    let text = lines.join("\n");
    // The comment's words, whatever the line breaks.
    let prose = lines
        .iter()
        .filter_map(|l| l.strip_prefix("# "))
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        prose.contains("This version does not run Level-B steps"),
        "{text}"
    );
    assert!(prose.contains("level_b_unsupported"), "{text}");
    assert!(!text.contains("On by"), "{text}");
    assert!(lines.contains(&"# enabled = true"), "{text}");
}

#[test]
fn shown_defaults_are_the_defaults() {
    let (text, count) = uncommented(EXAMPLE);
    let (_, keys) = raw::keys();
    let all: usize = keys.iter().map(Vec::len).sum();
    assert_eq!(count, all - NO_SHOWN_DEFAULT.len(), "{text}");
    assert_eq!(parse(text.as_bytes()).unwrap(), parse(b"").unwrap());
}

/// The example passes the analyzer's strict `[ai]` rules as written,
/// with every shown default uncommented, and with its example lines.
#[test]
fn the_example_passes_the_strict_ai_check() {
    let (shown, _) = uncommented(EXAMPLE);
    for t in [EXAMPLE, shown.as_str()] {
        assert_eq!(ai::check(&parse(t.as_bytes()).unwrap().ai), Ok(None), "{t}");
    }
    // The `ca_file` example shows a key that `parse` still reads and the
    // analyzer refuses in this version; it is left out here.
    let mut examples = String::new();
    for line in EXAMPLE.lines() {
        if example_key(line) == Some("ca_file") {
            continue;
        }
        if example_key(line).is_some() {
            examples.push_str(&line["# Example: ".len()..]);
        } else if !line.starts_with('#') {
            examples.push_str(line);
        }
        examples.push('\n');
    }
    let c = parse(examples.as_bytes()).unwrap();
    assert_eq!(c.ai.provider, Some(AiProvider::OpenAi));
    let endpoint = ai::check(&c.ai).unwrap().unwrap();
    assert!(!endpoint.host.is_empty());
    // The left-out `ca_file` line is refused by its own code.
    let line = EXAMPLE
        .lines()
        .find(|l| example_key(l) == Some("ca_file"))
        .expect("ai.ca_file has an example");
    let with = examples.replacen(
        "[ai]\n",
        &format!("[ai]\n{}\n", &line["# Example: ".len()..]),
        1,
    );
    let err = ai::check(&parse(with.as_bytes()).unwrap().ai).unwrap_err();
    assert_eq!(err.code, ai::CA_FILE_NOT_SUPPORTED);
}

#[test]
fn examples_are_accepted() {
    // The "# Example:" lines replace the defaults shown just above them;
    // all of them together must be a valid configuration.
    let mut text = String::new();
    let mut count = 0;
    for line in EXAMPLE.lines() {
        if example_key(line).is_some() {
            text.push_str(&line["# Example: ".len()..]);
            count += 1;
        } else if !line.starts_with('#') {
            text.push_str(line);
        }
        text.push('\n');
    }
    assert!(count >= 5);
    let c = parse(text.as_bytes()).unwrap();
    assert!(c.ai.endpoint.is_some());
    assert!(c.ai.ca_file.is_some());
    assert!(c.repositories.official.is_some());
    assert!(!c.allow.packages.is_empty());
    assert!(!c.notify.allowed_hosts.is_empty());
    assert_eq!(
        c.host.protection_level,
        Declaration::Declared(ProtectionLevel::Pl1)
    );
    // The webhook may be turned on with the example hosts.
    let on = text.replace("[notify]\n", "[notify]\nwebhook = true\n");
    assert!(parse(on.as_bytes()).unwrap().notify.webhook);
}

#[test]
fn every_key_is_documented() {
    let (tables, keys) = raw::keys();
    assert_eq!(tables.len(), keys.len());
    let sections = sections(EXAMPLE);
    let names: Vec<&str> = sections.iter().map(|(t, _)| *t).collect();
    assert_eq!(names, tables, "tables, in order");
    for ((table, lines), keys) in sections.iter().zip(&keys) {
        let shown: Vec<&str> = lines.iter().filter_map(|l| shown_key(l)).collect();
        let examples: Vec<&str> = lines.iter().filter_map(|l| example_key(l)).collect();
        for key in keys {
            let name = format!("{table}.{key}");
            if NO_SHOWN_DEFAULT.contains(&name.as_str()) {
                assert!(examples.contains(key), "{name} has no example");
                assert!(!shown.contains(key), "{name} has no default to show");
            } else {
                assert!(shown.contains(key), "{name}: default not shown");
            }
        }
        let mut once = shown.clone();
        once.sort_unstable();
        once.dedup();
        assert_eq!(once.len(), shown.len(), "[{table}]: a default shown twice");
        for key in shown.iter().chain(&examples) {
            assert!(keys.contains(key), "{table}.{key} is not a key");
        }
    }
}

#[test]
fn example_is_plain_ascii_within_79_columns() {
    for (n, line) in EXAMPLE.lines().enumerate() {
        assert!(line.is_ascii(), "line {}", n + 1);
        assert!(line.len() <= 79, "line {} is too long", n + 1);
        assert!(!line.ends_with(' '), "line {} has trailing space", n + 1);
        assert!(!line.contains('\t'), "line {} has a tab", n + 1);
    }
    assert!(EXAMPLE.ends_with('\n'));
    // No address other than the reserved example.invalid.
    for word in EXAMPLE.split(|c: char| c.is_whitespace() || c == '"') {
        if word.contains("://") && word != "https://" {
            assert!(word.starts_with("https://ai.example.invalid/"), "{word}");
        }
    }
}

/// The example shows the AI timeout's default from the one constant the
/// code uses ([`AI_TIMEOUT_DEFAULT_SECS`]).
#[test]
fn the_example_shows_the_ai_timeout_default() {
    let ai = sections(EXAMPLE)
        .into_iter()
        .find(|(t, _)| *t == "ai")
        .expect("an [ai] table");
    let shown: Vec<&str> =
        ai.1.iter()
            .filter(|l| shown_key(l) == Some("timeout_sec"))
            .copied()
            .collect();
    assert_eq!(
        shown,
        [format!("# timeout_sec = {AI_TIMEOUT_DEFAULT_SECS}").as_str()]
    );
    assert_eq!(
        parse(EXAMPLE.as_bytes()).unwrap().ai.timeout_sec,
        AI_TIMEOUT_DEFAULT_SECS
    );
}

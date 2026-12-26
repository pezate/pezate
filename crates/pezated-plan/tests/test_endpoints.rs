// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Test configuration names only hosts under `.invalid`.
//!
//! The configuration files used by the tests and the VM scenarios must
//! never point a client at a real host: a test that reached one would send
//! requests (and possibly a key) to a machine nobody controls, and its
//! result would depend on the network. `.invalid` is reserved and never
//! resolves (RFC 6761, section 6.4), so a host under it is safe to write.
//!
//! This test reads every TOML file under `ci/` and under
//! `crates/*/tests/fixtures` (recursively) with a simple line scan: for
//! each `key = "value"` line, and each `key = "value"` pair of an inline
//! table, whose key ends in `endpoint` or `url`, the host of the value
//! must end in `.invalid`. A value with `://` is read as a URL (the host is
//! between `://` and the next `/`, without user info or port); any other
//! value is read as a bare host. Loopback and private addresses are
//! refused here too: a test that needs its own TLS server builds that
//! address in Rust code, never in a fixture file.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every `.toml` file under `dir`, recursively, in a fixed order.
fn toml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|e| e.unwrap())
        .collect();
    entries.sort_by_key(|e| e.path());
    for e in entries {
        let path = e.path();
        let kind = e.file_type().unwrap();
        if kind.is_dir() {
            toml_files(&path, out);
        } else if kind.is_file() && path.extension().is_some_and(|x| x == "toml") {
            out.push(path);
        }
    }
}

/// Whether `key` names an endpoint field.
fn is_endpoint_key(key: &str) -> bool {
    let key = key.trim().trim_matches('"');
    let last = key.rsplit('.').next().unwrap_or(key).to_ascii_lowercase();
    last.ends_with("endpoint") || last.ends_with("url")
}

/// The host a value names: the part between `://` and the next `/` of a
/// URL, without user info and port, or the bare host of any other value.
fn host_of(value: &str) -> String {
    let rest = value.split_once("://").map_or(value, |(_, r)| r);
    let authority = rest.split('/').next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.to_ascii_lowercase()
}

/// The `(key, string value)` pairs of one line: the line's own pair, and
/// the pairs of an inline table on it. Comment lines and table headers
/// have none; a value that is not a basic string is skipped.
fn pairs(line: &str) -> Vec<(String, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
        return Vec::new();
    }
    let mut out = Vec::new();
    let Some((key, value)) = line.split_once('=') else {
        return out;
    };
    let value = value.trim();
    if let Some(inner) = value.strip_prefix('{') {
        let inner = inner.split('}').next().unwrap_or("");
        for part in inner.split(',') {
            out.extend(pairs(part));
        }
    } else if let Some(s) = value.strip_prefix('"') {
        if let Some(end) = s.find('"') {
            out.push((key.to_string(), s[..end].to_string()));
        }
    }
    out
}

/// The lines of `text` whose endpoint fields name a host outside
/// `.invalid`, as `line number: line`.
fn bad_lines(text: &str) -> Vec<String> {
    let mut bad = Vec::new();
    for (i, line) in text.lines().enumerate() {
        for (key, value) in pairs(line) {
            if !is_endpoint_key(&key) {
                continue;
            }
            let host = host_of(&value);
            let host = host.strip_suffix('.').unwrap_or(&host);
            if host == "invalid" || !host.ends_with(".invalid") {
                bad.push(format!("{}: {}", i + 1, line.trim()));
            }
        }
    }
    bad
}

#[test]
fn test_configuration_endpoints_are_under_invalid() {
    let root = root();
    let mut files = Vec::new();
    toml_files(&root.join("ci"), &mut files);
    let in_ci = files.len();
    let mut crates: Vec<_> = std::fs::read_dir(root.join("crates"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    crates.sort();
    for c in crates {
        let fixtures = c.join("tests/fixtures");
        if fixtures.is_dir() {
            toml_files(&fixtures, &mut files);
        }
    }
    // Both places were read, so a moved directory cannot pass quietly.
    assert!(in_ci > 0, "no TOML file under ci/");
    assert!(
        files.len() > in_ci,
        "no TOML file under crates/*/tests/fixtures"
    );

    let mut bad = Vec::new();
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        for line in bad_lines(&text) {
            bad.push(format!(
                "{}:{line}",
                f.strip_prefix(&root).unwrap_or(f).display()
            ));
        }
    }
    assert!(
        bad.is_empty(),
        "test configuration must name only hosts under .invalid: {bad:?}"
    );
}

/// The scan itself: it flags real, loopback and private hosts in plain
/// and inline-table fields, and accepts hosts under `.invalid`.
#[test]
fn the_scan_flags_hosts_outside_invalid() {
    for line in [
        "endpoint = \"https://api.example.com/v1\"",
        "endpoint = \"https://127.0.0.1:8443/v1\"",
        "endpoint = \"https://[::1]/v1\"",
        "endpoint = \"https://10.0.0.5:8443/v1/chat/completions\"",
        "endpoint = \"https://user@ai.invalid.example.com/v1\"",
        "endpoint = \"https://invalid/v1\"",
        "ai.endpoint = \"https://x.example/v1\"",
        "url = \"https://hooks.example.com/x\"",
        "webhook = { url = \"https://hooks.example.com/x\", format = \"slack\" }",
        "endpoint = \"localhost\"",
    ] {
        assert_eq!(bad_lines(line).len(), 1, "{line}");
    }
    for line in [
        "endpoint = \"https://ai.invalid/v1\"",
        "endpoint = \"https://ai.example.invalid:8443/v1\"",
        "endpoint = \"https://AI.Example.INVALID./v1\"",
        "webhook = { url = \"https://hooks.invalid/x\" }",
        "# endpoint = \"https://api.example.com/v1\"",
        "[endpoint]",
        "model = \"https://api.example.com\"",
        "endpoint_timeout_sec = 5",
    ] {
        assert!(bad_lines(line).is_empty(), "{line}");
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Dependency lists embedded in executables: the cargo-auditable audit
//! data (`.dep-v0`) of Rust programs.
//!
//! The bytes come from an untrusted file and are parsed only in the ELF
//! parser child ([`crate::elfchild`]), from the section bytes the ELF
//! parser ([`crate::elf`]) found by name. Every name and version is
//! checked against a strict character set and length before it is kept,
//! so what leaves the child is plain ASCII. A file's author can write
//! any of it: the lists are used only to add warnings (an OSV match),
//! never to clear one.
//!
//! Go build information is not read: its binary layout has no public
//! specification.
//!
//! # Rust
//!
//! Documents followed: cargo-auditable's "Parsing the data embedded by
//! cargo-auditable" and its JSON schema
//! (<https://github.com/rust-secure-code/cargo-auditable/blob/master/PARSING.md>,
//! `cargo-auditable.schema.json`): a section `.dep-v0` holding
//! zlib-compressed UTF-8 JSON, an object with `packages`, each with
//! `name`, `version` and `source`. The output of the decompression is
//! capped ([`MAX_INFLATED`]), as the document advises, and the JSON
//! is checked to nest at most [`MAX_JSON_DEPTH`] levels before it is
//! parsed. Packages whose
//! source is not crates.io (git, local, another registry) are kept as
//! [`Role::OtherSource`] and not matched. Versions are semantic versions
//! ([`crate::semver`]).

use serde_json::Value;

use crate::inflate;
use crate::semver::Version;

/// The ELF section of cargo-auditable.
pub const RUST_SECTION: &[u8] = b".dep-v0";
/// The largest section read.
pub const MAX_SECTION: u64 = 1024 * 1024;
/// The most bytes the `.dep-v0` data may inflate to.
pub const MAX_INFLATED: usize = 1024 * 1024;
/// The deepest nesting of arrays and objects accepted in the `.dep-v0`
/// JSON (the top-level object is level 1). The documented shape nests 4
/// levels (the object, `packages`, a package, its `dependencies`); 8
/// leaves room for fields added later and stops a deeply nested document
/// before the parser recurses into it.
pub const MAX_JSON_DEPTH: usize = 8;
/// The most packages kept for one file.
pub const MAX_MODULES: usize = 2048;
/// The longest crate name kept (crates.io's limit).
pub const MAX_CRATE_NAME: usize = 64;

/// The stable problem codes of [`Embedded::problems`] (and of the ELF
/// facts, for a section that could not be read).
pub mod codes {
    /// The section is larger than [`super::MAX_SECTION`]; not read.
    pub const DEPS_SECTION_TOO_LARGE: &str = "deps_section_too_large";
    /// The section lies outside the bytes read.
    pub const DEPS_SECTION_TRUNCATED: &str = "deps_section_truncated";
    /// Some section name lies past the part of the section name string
    /// table that is read (the table's first 64 KiB, or bytes that were
    /// not read), so whether there is a `.dep-v0` section is not known;
    /// no list is read.
    pub const DEPS_NAMES_NOT_READ: &str = "deps_names_not_read";
    /// The `.dep-v0` data could not be inflated (the reason is
    /// [`crate::inflate::codes`], not kept).
    pub const RUST_BAD_ZLIB: &str = "rust_bad_zlib";
    /// The `.dep-v0` data inflates to more than [`super::MAX_INFLATED`].
    pub const RUST_TOO_LARGE: &str = "rust_too_large";
    /// The `.dep-v0` data is not JSON of the documented shape (this
    /// includes JSON nested deeper than [`super::MAX_JSON_DEPTH`]).
    pub const RUST_BAD_JSON: &str = "rust_bad_json";
    /// A package with a name or version that is not valid; left out.
    pub const RUST_BAD_PACKAGE: &str = "rust_bad_package";
    /// More packages than [`super::MAX_MODULES`]; the rest are left out.
    pub const DEPS_TOO_MANY: &str = "deps_too_many";

    /// Every code above.
    pub const ALL: &[&str] = &[
        DEPS_SECTION_TOO_LARGE,
        DEPS_SECTION_TRUNCATED,
        DEPS_NAMES_NOT_READ,
        RUST_BAD_ZLIB,
        RUST_TOO_LARGE,
        RUST_BAD_JSON,
        RUST_BAD_PACKAGE,
        DEPS_TOO_MANY,
    ];
}

use codes as c;

/// The OSV ecosystem of a list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ecosystem {
    /// Rust crates (OSV `crates.io`).
    CratesIo,
}

impl Ecosystem {
    /// The OSV ecosystem name.
    pub fn code(self) -> &'static str {
        match self {
            Ecosystem::CratesIo => "crates.io",
        }
    }

    /// The ecosystem of an OSV name.
    pub fn from_code(s: &str) -> Option<Ecosystem> {
        match s {
            "crates.io" => Some(Ecosystem::CratesIo),
            _ => None,
        }
    }

    /// Whether `name` is a valid package name of this ecosystem.
    pub fn valid_name(self, name: &str) -> bool {
        match self {
            Ecosystem::CratesIo => valid_crate_name(name),
        }
    }
}

/// Where a package comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A package from crates.io.
    CratesIo,
    /// A package from another source (not matched).
    OtherSource,
}

impl Role {
    /// The code in the facts.
    pub fn code(self) -> &'static str {
        match self {
            Role::CratesIo => "crates_io",
            Role::OtherSource => "other_source",
        }
    }

    /// The role of a code.
    pub fn from_code(s: &str) -> Option<Role> {
        [Role::CratesIo, Role::OtherSource]
            .into_iter()
            .find(|r| r.code() == s)
    }

    /// Whether a package of this role is matched against OSV.
    pub fn matched(self) -> bool {
        matches!(self, Role::CratesIo)
    }
}

/// One package of a list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    /// The crate name, checked ([`Ecosystem::valid_name`]).
    pub name: String,
    /// The version as written, checked ([`valid_version`]).
    pub version: String,
    /// Where it comes from.
    pub role: Role,
}

/// The dependency list of one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Embedded {
    /// The ecosystem.
    pub ecosystem: Ecosystem,
    /// The packages, at most [`MAX_MODULES`].
    pub modules: Vec<Module>,
    /// Problem codes of [`codes`], each once, in the order first met.
    pub problems: Vec<&'static str>,
}

impl Embedded {
    fn new(ecosystem: Ecosystem) -> Embedded {
        Embedded {
            ecosystem,
            modules: Vec::new(),
            problems: Vec::new(),
        }
    }

    fn problem(&mut self, code: &'static str) {
        if !self.problems.contains(&code) {
            self.problems.push(code);
        }
    }

    fn add(&mut self, m: Module) {
        if self.modules.len() >= MAX_MODULES {
            self.problem(c::DEPS_TOO_MANY);
        } else {
            self.modules.push(m);
        }
    }

    /// A list that only says why it is empty.
    pub fn failed(ecosystem: Ecosystem, code: &'static str) -> Embedded {
        let mut e = Embedded::new(ecosystem);
        e.problem(code);
        e
    }
}

/// A crate name as crates.io accepts it: ASCII letters, digits, `-` and
/// `_`, at most [`MAX_CRATE_NAME`] bytes.
pub fn valid_crate_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_CRATE_NAME
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `v` is a version of `ecosystem` as kept: a semantic version.
pub fn valid_version(ecosystem: Ecosystem, v: &str) -> bool {
    match ecosystem {
        Ecosystem::CratesIo => Version::parse(v).is_some(),
    }
}

/// Parse the bytes of a `.dep-v0` section.
pub fn parse_rust(section: &[u8]) -> Embedded {
    let mut e = Embedded::new(Ecosystem::CratesIo);
    let json = match inflate::zlib_decompress(section, MAX_INFLATED) {
        Ok(j) => j,
        Err(inflate::codes::ZLIB_TOO_LARGE) => {
            e.problem(c::RUST_TOO_LARGE);
            return e;
        }
        Err(_) => {
            e.problem(c::RUST_BAD_ZLIB);
            return e;
        }
    };
    if !nests_within(&json, MAX_JSON_DEPTH) {
        e.problem(c::RUST_BAD_JSON);
        return e;
    }
    let Ok(v) = serde_json::from_slice::<Value>(&json) else {
        e.problem(c::RUST_BAD_JSON);
        return e;
    };
    let Some(packages) = v.get("packages").and_then(Value::as_array) else {
        e.problem(c::RUST_BAD_JSON);
        return e;
    };
    for p in packages {
        let name = p.get("name").and_then(Value::as_str);
        let version = p.get("version").and_then(Value::as_str);
        let source = p.get("source");
        let (Some(name), Some(version), Some(source)) = (name, version, source) else {
            e.problem(c::RUST_BAD_PACKAGE);
            continue;
        };
        if !valid_crate_name(name) || !valid_version(Ecosystem::CratesIo, version) {
            e.problem(c::RUST_BAD_PACKAGE);
            continue;
        }
        // The schema's description says the source serializes to
        // "crates.io"; its enum lists "CratesIo". Both are taken.
        let role = match source.as_str() {
            Some("crates.io" | "CratesIo") => Role::CratesIo,
            _ => Role::OtherSource,
        };
        e.add(Module {
            name: name.to_string(),
            version: version.to_string(),
            role,
        });
    }
    e
}

/// Whether the arrays and objects of `json` nest at most `max` levels.
/// Brackets inside strings are not counted. Only the nesting is looked
/// at: the parser that runs after this checks the rest, so text that is
/// not JSON may pass here and is refused there.
fn nests_within(json: &[u8], max: usize) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &b in json {
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'[' | b'{' => {
                depth += 1;
                if depth > max {
                    return false;
                }
            }
            b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    fn names(e: &Embedded) -> Vec<(String, String, &'static str)> {
        e.modules
            .iter()
            .map(|m| (m.name.clone(), m.version.clone(), m.role.code()))
            .collect()
    }

    const RUST_JSON: &str = r#"{"format":1,"packages":[
{"name":"tool","version":"0.1.0","source":"local","root":true,"dependencies":[1,2]},
{"name":"made-up-crate","version":"1.2.3","source":"crates.io"},
{"name":"other_crate","version":"0.9.0-beta.1","source":"CratesIo","kind":"build"},
{"name":"forked","version":"2.0.0","source":"git"},
{"name":"bad name","version":"1.0.0","source":"crates.io"},
{"name":"badver","version":"1.0","source":"crates.io"},
{"name":"noversion","source":"crates.io"}]}"#;

    #[test]
    fn rust_audit_data() {
        let e = parse_rust(&crate::inflate::zlib_stored(RUST_JSON.as_bytes()));
        let s = |a: &str| a.to_string();
        assert_eq!(
            names(&e),
            vec![
                (s("tool"), s("0.1.0"), "other_source"),
                (s("made-up-crate"), s("1.2.3"), "crates_io"),
                (s("other_crate"), s("0.9.0-beta.1"), "crates_io"),
                (s("forked"), s("2.0.0"), "other_source"),
            ]
        );
        assert_eq!(e.problems, vec![c::RUST_BAD_PACKAGE]);
    }

    #[test]
    fn rust_refusals() {
        assert_eq!(parse_rust(b"").problems, vec![c::RUST_BAD_ZLIB]);
        assert_eq!(
            parse_rust(b"{\"packages\":[]}").problems,
            vec![c::RUST_BAD_ZLIB]
        );
        let z = |s: &[u8]| crate::inflate::zlib_stored(s);
        assert_eq!(parse_rust(&z(b"not json")).problems, vec![c::RUST_BAD_JSON]);
        assert_eq!(
            parse_rust(&z(b"{\"pkgs\":[]}")).problems,
            vec![c::RUST_BAD_JSON]
        );
        assert_eq!(parse_rust(&z(b"\xff\xfe")).problems, vec![c::RUST_BAD_JSON]);
        let big = vec![b' '; MAX_INFLATED + 1];
        assert_eq!(parse_rust(&z(&big)).problems, vec![c::RUST_TOO_LARGE]);
        let ok = parse_rust(&z(b"{\"packages\":[]}"));
        assert!(ok.modules.is_empty() && ok.problems.is_empty());
    }

    /// A document of one good package that nests `depth` levels: the
    /// object, `packages`, the package and `depth - 3` arrays in an extra
    /// field of the package.
    fn nested(depth: usize) -> String {
        let extra = depth - 3;
        format!(
            "{{\"packages\":[{{\"name\":\"made-up-crate\",\"version\":\"1.2.3\",\
             \"source\":\"crates.io\",\"x\":{}{}}}]}}",
            "[".repeat(extra),
            "]".repeat(extra)
        )
    }

    #[test]
    fn json_depth_limit() {
        let z = |s: &str| crate::inflate::zlib_stored(s.as_bytes());
        // The documented shape (4 levels) and the limit itself are read.
        for depth in [4, MAX_JSON_DEPTH] {
            let e = parse_rust(&z(&nested(depth)));
            assert!(e.problems.is_empty(), "{depth}: {:?}", e.problems);
            assert_eq!(e.modules.len(), 1, "{depth}");
        }
        // One level past it is refused before it is parsed.
        let e = parse_rust(&z(&nested(MAX_JSON_DEPTH + 1)));
        assert_eq!(e.problems, vec![c::RUST_BAD_JSON]);
        assert!(e.modules.is_empty());
        // Far past it (deeper than the parser's own recursion limit).
        let e = parse_rust(&z(&nested(10_000)));
        assert_eq!(e.problems, vec![c::RUST_BAD_JSON]);
        // Brackets and escaped quotes inside strings do not count.
        let j = nested(MAX_JSON_DEPTH)
            .replace("\"x\":", "\"note\":\"[[[[[[[[[[\\\"{{{{{{{{{{\",\"x\":");
        let e = parse_rust(&z(&j));
        assert!(e.problems.is_empty(), "{j}: {:?}", e.problems);
        assert_eq!(e.modules.len(), 1);
    }

    #[test]
    fn nesting_count() {
        assert!(nests_within(b"", 0));
        assert!(nests_within(b"{}", 1));
        assert!(!nests_within(b"{}", 0));
        assert!(nests_within(b"[[],[],{}]", 2));
        assert!(!nests_within(b"[[[]]]", 2));
        assert!(nests_within(b"[\"[[[\"]", 1));
        assert!(nests_within(b"[\"\\\\\"]", 1));
        assert!(!nests_within(b"[\"\\\\\",[]]", 1));
    }

    #[test]
    fn package_cap() {
        let mut j = String::from("{\"packages\":[");
        for i in 0..MAX_MODULES + 5 {
            if i > 0 {
                j.push(',');
            }
            j.push_str(&format!(
                "{{\"name\":\"c{i}\",\"version\":\"1.0.0\",\"source\":\"crates.io\"}}"
            ));
        }
        j.push_str("]}");
        let e = parse_rust(&crate::inflate::zlib_stored(j.as_bytes()));
        assert_eq!(e.modules.len(), MAX_MODULES);
        assert_eq!(e.problems, vec![c::DEPS_TOO_MANY]);
    }

    #[test]
    fn names_and_versions() {
        assert!(valid_crate_name("serde_json"));
        assert!(valid_crate_name("made-up"));
        for bad in ["", "a.b", "a b", "a/b", "a\tb"] {
            assert!(!valid_crate_name(bad), "{bad}");
        }
        assert!(!valid_crate_name(&"a".repeat(MAX_CRATE_NAME + 1)));
        assert!(valid_version(Ecosystem::CratesIo, "1.0.0"));
        assert!(!valid_version(Ecosystem::CratesIo, "v1.0.0"));
        assert_eq!(Ecosystem::from_code("crates.io"), Some(Ecosystem::CratesIo));
        assert_eq!(Ecosystem::from_code("Go"), None);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

/// A small status file: multi-arch, a hold, an epoch, continuation lines,
/// and entries that are not installed.
const SAMPLE: &str = "\
Package: zlib1g
Status: install ok installed
Priority: required
Architecture: amd64
Multi-Arch: same
Version: 1:1.2.13.dfsg-1
Description: compression library - runtime
 zlib is a library implementing the deflate compression method found
 in gzip and PKZIP.
 .
 This package includes the shared library.

Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.36-9+deb12u4
Depends: libgcc-s1
Conffiles:
 /etc/ld.so.conf.d/x86_64-linux-gnu.conf d4e7a7b88a71b5ffd9e2644e71a0cfab

Package: openssl
Status: hold ok installed
Architecture: amd64
Version: 3.0.15-1~deb12u1

Package: libc6
Status: install ok installed
Architecture: i386
Version: 2.36-9+deb12u4

Package: oldpkg
Status: deinstall ok config-files
Architecture: amd64
Version: 1.0-1

Package: gone
Status: purge ok not-installed
";

/// `printf 'libc6\tamd64\t2.36-9+deb12u4\nlibc6\ti386\t2.36-9+deb12u4\n
/// openssl\tamd64\t3.0.15-1~deb12u1\nzlib1g\tamd64\t1:1.2.13.dfsg-1\n'
/// | sha256sum` (one line, no break).
const SAMPLE_HASH: &str = "sha256:94fbc9681ef17f600e5dcf75e2530dd043070e23f9e89a969e07831050d8bc43";

/// `printf '' | sha256sum`.
const EMPTY_HASH: &str = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn code(s: &str) -> &'static str {
    parse_dpkg_status(s.as_bytes()).unwrap_err().code
}

fn stanza(name: &str, arch: &str, version: &str, status: &str) -> String {
    format!("Package: {name}\nStatus: {status}\nArchitecture: {arch}\nVersion: {version}\n")
}

fn hash_shape_ok(h: &str) -> bool {
    h.len() == 71
        && h.starts_with("sha256:")
        && h[7..]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

#[test]
fn normal_multi_stanza() {
    let db = parse_dpkg_status(SAMPLE.as_bytes()).unwrap();
    assert_eq!(db.installed_count(), 4);
    assert_eq!(db.installed("zlib1g").unwrap(), Some("1:1.2.13.dfsg-1"));
    assert_eq!(db.installed("openssl").unwrap(), Some("3.0.15-1~deb12u1"));
    assert_eq!(db.installed("libc6").unwrap(), Some("2.36-9+deb12u4"));
    assert_eq!(db.installed("nosuch").unwrap(), None);
}

#[test]
fn not_installed_and_config_files_excluded() {
    let db = parse_dpkg_status(SAMPLE.as_bytes()).unwrap();
    assert_eq!(db.installed("oldpkg").unwrap(), None);
    assert_eq!(db.installed("gone").unwrap(), None);
    for state in [
        "half-installed",
        "unpacked",
        "half-configured",
        "triggers-awaited",
        "triggers-pending",
    ] {
        let s = stanza("aa", "amd64", "1.0", &format!("install ok {state}"));
        let db = parse_dpkg_status(s.as_bytes()).unwrap();
        assert_eq!(db.installed("aa").unwrap(), None, "{state}");
        assert_eq!(db.inventory_hash(), EMPTY_HASH);
    }
}

#[test]
fn continuation_lines_accepted_and_not_kept() {
    let s = "Package: aa\nDescription: short\n line one\n\tline two\n .\nStatus: install ok installed\nArchitecture: all\nVersion: 1.0\n";
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(db.installed("aa").unwrap(), Some("1.0"));
    // Nothing of the description is kept: the Db is only these fields.
    assert!(!format!("{db:?}").contains("line"));
    // A continuation of a kept field is refused, not merged.
    assert_eq!(
        code("Package: aa\nVersion: 1.0\n -1\nStatus: install ok installed\nArchitecture: all\n"),
        "multiline_field"
    );
    // A continuation with nothing to continue.
    assert_eq!(code(" orphan\nPackage: aa\n"), "bad_line");
}

#[test]
fn held_sorted_unique() {
    let mut s = String::new();
    s += &stanza("zz", "amd64", "1.0", "hold ok installed");
    s += "\n";
    s += &stanza("aa", "amd64", "1.0", "hold ok installed");
    s += "\n";
    s += &stanza("aa", "i386", "1.0", "hold ok installed");
    s += "\n";
    s += &stanza("mm", "amd64", "1.0", "install ok installed");
    s += "\n";
    // A hold on a package that is not installed still counts.
    s += "Package: rm\nStatus: hold ok not-installed\n";
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(db.held(), vec!["aa", "rm", "zz"]);
    let db = parse_dpkg_status(SAMPLE.as_bytes()).unwrap();
    assert_eq!(db.held(), vec!["openssl"]);
}

#[test]
fn multi_arch() {
    let mut s = stanza("libfoo1", "amd64", "1.0-1", "install ok installed");
    s += "\n";
    s += &stanza("libfoo1", "i386", "1.0-2", "install ok installed");
    s += "\n";
    s += &stanza("libbar1", "arm64", "2.0", "install ok installed");
    s += "\n";
    s += &stanza("libbar1", "armhf", "2.0", "install ok installed");
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(db.installed("libfoo1").unwrap_err().code, "ambiguous_arch");
    assert_eq!(db.installed("libbar1").unwrap(), Some("2.0"));
    // A name that is a prefix of another is not mixed up with it.
    let mut s = stanza("libfoo", "amd64", "1.0", "install ok installed");
    s += "\n";
    s += &stanza("libfoo1", "amd64", "2.0", "install ok installed");
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(db.installed("libfoo").unwrap(), Some("1.0"));
    // Only installed entries count: a config-files i386 copy is ignored.
    let mut s = stanza("libfoo1", "amd64", "1.0", "install ok installed");
    s += "\n";
    s += &stanza("libfoo1", "i386", "0.9", "deinstall ok config-files");
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(db.installed("libfoo1").unwrap(), Some("1.0"));
}

#[test]
fn invalid_names_refused() {
    for bad in ["A", "Ab", "-ab", "a_b", "a b", "\u{e9}t\u{e9}", "a"] {
        let s = stanza(bad, "amd64", "1.0", "install ok installed");
        assert_eq!(code(&s), "bad_name", "{bad:?}");
    }
    // Even on entries that are not installed.
    assert_eq!(
        code("Package: Bad\nStatus: purge ok not-installed\n"),
        "bad_name"
    );
    let db = parse_dpkg_status(SAMPLE.as_bytes()).unwrap();
    assert_eq!(db.installed("Bad").unwrap_err().code, "bad_name");
    assert_eq!(db.installed("").unwrap_err().code, "bad_name");
}

#[test]
fn invalid_versions_refused() {
    for bad in ["", "a1.0", "1.0-", ":1.0", "x:1.0", "1.0_1", "1.0 1", "1:"] {
        let s = stanza("aa", "amd64", bad, "install ok installed");
        assert_eq!(code(&s), "bad_version", "{bad:?}");
    }
    // A bad version on a config-files entry still refuses the database.
    let s = stanza("aa", "amd64", "a1", "deinstall ok config-files");
    assert_eq!(code(&s), "bad_version");
}

#[test]
fn invalid_arch_refused() {
    let long = "a".repeat(MAX_ARCH_LEN + 1);
    for bad in ["", "AMD64", "amd_64", "amd 64", "x86.64", long.as_str()] {
        let s = stanza("aa", bad, "1.0", "install ok installed");
        assert_eq!(code(&s), "bad_arch", "{bad:?}");
    }
    let ok = "a".repeat(MAX_ARCH_LEN);
    let s = stanza("aa", &ok, "1.0", "install ok installed");
    assert!(parse_dpkg_status(s.as_bytes()).is_ok());
}

#[test]
fn invalid_status_refused() {
    for bad in [
        "",
        "install ok",
        "install ok installed extra",
        "install bad installed",
        "want ok installed",
        "install ok Installed",
        "install ok gone",
    ] {
        let s = stanza("aa", "amd64", "1.0", bad);
        assert_eq!(code(&s), "bad_status", "{bad:?}");
    }
}

#[test]
fn missing_fields_refused() {
    assert_eq!(
        code("Status: install ok installed\nVersion: 1.0\n"),
        "missing_package"
    );
    assert_eq!(code("Package: aa\nVersion: 1.0\n"), "missing_status");
    assert_eq!(
        code("Package: aa\nStatus: install ok installed\nVersion: 1.0\n"),
        "missing_arch"
    );
    assert_eq!(
        code("Package: aa\nStatus: install ok installed\nArchitecture: all\n"),
        "missing_version"
    );
    // Not installed: architecture and version may be absent.
    assert!(parse_dpkg_status(b"Package: aa\nStatus: unknown ok not-installed\n").is_ok());
}

#[test]
fn malformed_lines_refused() {
    assert_eq!(code("Package aa\n"), "bad_line");
    assert_eq!(code(": value\n"), "bad_line");
    assert_eq!(code("Pack age: aa\n"), "bad_line");
    assert_eq!(code("#Package: aa\n"), "bad_line");
    assert_eq!(code("-Package: aa\n"), "bad_line");
    assert_eq!(
        code("Package: aa\r\nStatus: install ok installed\n"),
        "bad_name"
    );
}

#[test]
fn field_names_ignore_case_and_blanks_are_trimmed() {
    let s = "package: aa\nSTATUS:  install  ok\tinstalled \narchitecture:all\nversion: 1.0\t\n";
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(db.installed("aa").unwrap(), Some("1.0"));
}

#[test]
fn duplicates_refused() {
    let mut s = stanza("aa", "amd64", "1.0", "install ok installed");
    s += "\n";
    s += &stanza("aa", "amd64", "1.1", "install ok installed");
    assert_eq!(code(&s), "duplicate_package");
    // Same name and arch, but only one installed: not a duplicate.
    let mut s = stanza("aa", "amd64", "1.0", "install ok installed");
    s += "\n";
    s += &stanza("aa", "amd64", "0.9", "deinstall ok config-files");
    assert!(parse_dpkg_status(s.as_bytes()).is_ok());
    // A kept field twice in one stanza.
    assert_eq!(
        code("Package: aa\nPackage: bb\nStatus: install ok installed\n"),
        "duplicate_field"
    );
    assert_eq!(
        code("Package: aa\nversion: 1.0\nVersion: 2.0\nStatus: install ok installed\nArchitecture: all\n"),
        "duplicate_field"
    );
}

#[test]
fn limits() {
    // Input size.
    let big = vec![b'#'; MAX_INPUT + 1];
    assert_eq!(parse_dpkg_status(&big).unwrap_err().code, "too_large");
    // Kept field length; an unkept field may be longer.
    let long = format!("1.{}", "0".repeat(MAX_FIELD_LEN));
    let s = stanza("aa", "amd64", &long, "install ok installed");
    assert_eq!(code(&s), "field_too_long");
    let s = format!(
        "{}Description: {}\n",
        stanza("aa", "amd64", "1.0", "install ok installed"),
        "x".repeat(10 * MAX_FIELD_LEN)
    );
    assert!(parse_dpkg_status(s.as_bytes()).is_ok());
    // Stanza count: exactly the maximum is fine, one more is refused.
    let one = "Package: aa\nStatus: purge ok not-installed\n\n";
    let s = one.repeat(MAX_STANZAS);
    assert!(parse_dpkg_status(s.as_bytes()).is_ok());
    let s = one.repeat(MAX_STANZAS + 1);
    assert_eq!(code(&s), "too_many_stanzas");
}

#[test]
fn empty_input() {
    let db = parse_dpkg_status(b"").unwrap();
    assert_eq!(db.installed_count(), 0);
    assert!(db.held().is_empty());
    assert_eq!(db.inventory_hash(), EMPTY_HASH);
    let db = parse_dpkg_status(b"\n\n\n").unwrap();
    assert_eq!(db.inventory_hash(), EMPTY_HASH);
}

#[test]
fn hash_stability() {
    let db = parse_dpkg_status(SAMPLE.as_bytes()).unwrap();
    assert_eq!(db.inventory_hash(), SAMPLE_HASH);
}

#[test]
fn hash_order_independent() {
    let stanzas: Vec<&str> = SAMPLE.split("\n\n").collect();
    let mut rev: Vec<&str> = stanzas.clone();
    rev.reverse();
    let rev = rev.join("\n\n") + "\n";
    let db = parse_dpkg_status(rev.as_bytes()).unwrap();
    assert_eq!(db.inventory_hash(), SAMPLE_HASH);
    // Extra blank lines, unkept fields and field order do not matter.
    let shuffled = "\n\nVersion: 2.36-9+deb12u4\nArchitecture: i386\nStatus: install ok installed\nPackage: libc6\nHomepage: x\n\n\n\
        Package: openssl\nVersion: 3.0.15-1~deb12u1\nStatus: hold ok installed\nArchitecture: amd64\n\n\
        Package: zlib1g\nArchitecture: amd64\nVersion: 1:1.2.13.dfsg-1\nStatus: install ok installed\n\n\
        Package: libc6\nArchitecture: amd64\nVersion: 2.36-9+deb12u4\nStatus: install ok installed";
    let db = parse_dpkg_status(shuffled.as_bytes()).unwrap();
    assert_eq!(db.inventory_hash(), SAMPLE_HASH);
}

#[test]
fn hash_changes_with_content() {
    let base = parse_dpkg_status(SAMPLE.as_bytes())
        .unwrap()
        .inventory_hash();
    // Epoch dropped, arch changed, a package added, one removed: all differ.
    for (from, to) in [
        ("1:1.2.13.dfsg-1", "1.2.13.dfsg-1"),
        ("Architecture: i386", "Architecture: armhf"),
        (
            "purge ok not-installed",
            "install ok installed\nArchitecture: all\nVersion: 1",
        ),
        ("hold ok installed", "hold ok unpacked"),
    ] {
        let s = SAMPLE.replace(from, to);
        let h = parse_dpkg_status(s.as_bytes()).unwrap().inventory_hash();
        assert!(hash_shape_ok(&h));
        assert_ne!(h, base, "{from}");
    }
    // Holds and unkept fields do not change it.
    let s = SAMPLE
        .replace("hold ok installed", "install ok installed")
        .replace("Priority: required", "Priority: optional");
    let h = parse_dpkg_status(s.as_bytes()).unwrap().inventory_hash();
    assert_eq!(h, base);
}

#[test]
fn display_is_only_the_code() {
    let e = parse_dpkg_status(b"Package: SECRET\nStatus: install ok installed\n").unwrap_err();
    assert_eq!(e.to_string(), "bad_name");
    assert!(!format!("{e:?}").contains("SECRET"));
}

#[test]
fn real_status_file_if_present() {
    let path = "/var/lib/dpkg/status";
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let db = parse_dpkg_status(&bytes).expect("this machine's dpkg status parses");
    assert!(hash_shape_ok(&db.inventory_hash()));
    let _ = db.held();
}

#[test]
fn latin1_in_unkept_fields_is_accepted() {
    // "Caf\xe9" and "na\xefve" in Latin-1: not UTF-8, in a description and
    // its continuation, and in an unkept field of a not-installed entry.
    let mut s = stanza("aa", "amd64", "1.0", "install ok installed").into_bytes();
    s.extend_from_slice(b"Description: Caf\xe9 tools\n na\xefve \xff\xfe\n\n");
    s.extend_from_slice(b"Package: bb\nStatus: purge ok not-installed\nMaintainer: J\xf6rg\n");
    let db = parse_dpkg_status(&s).unwrap();
    assert_eq!(db.installed("aa").unwrap(), Some("1.0"));
    // The same database without those fields hashes the same.
    let plain = stanza("aa", "amd64", "1.0", "install ok installed");
    assert_eq!(
        db.inventory_hash(),
        parse_dpkg_status(plain.as_bytes())
            .unwrap()
            .inventory_hash()
    );
    // Line structure is still checked inside unkept bytes.
    let mut bad = stanza("aa", "amd64", "1.0", "install ok installed").into_bytes();
    bad.extend_from_slice(b"Descr\xe9ption: x\n");
    assert_eq!(parse_dpkg_status(&bad).unwrap_err().code, "bad_line");
}

#[test]
fn non_utf8_kept_field_refused() {
    for (field, value) in [
        ("Package", &b"a\xe9b"[..]),
        ("Version", b"1.0\xff"),
        ("Architecture", b"amd\xc3"),
        ("Status", b"install ok install\xe9d"),
    ] {
        let mut s = Vec::new();
        for (f, v) in [
            ("Package", &b"aa"[..]),
            ("Version", b"1.0"),
            ("Architecture", b"amd64"),
            ("Status", b"install ok installed"),
        ] {
            s.extend_from_slice(f.as_bytes());
            s.extend_from_slice(b": ");
            s.extend_from_slice(if f == field { value } else { v });
            s.push(b'\n');
        }
        assert_eq!(
            parse_dpkg_status(&s).unwrap_err().code,
            "not_utf8",
            "{field}"
        );
    }
    // Valid UTF-8 that is not allowed is refused by the field's own check.
    let s = stanza("a\u{e9}b", "amd64", "1.0", "install ok installed");
    assert_eq!(code(&s), "bad_name");
}

#[test]
fn by_name_view() {
    let mut s = stanza("libfoo1", "amd64", "1.0-1", "install ok installed");
    s += "\n";
    s += &stanza("libfoo1", "i386", "1.0-2", "install ok installed");
    s += "\n";
    s += &stanza("libfoo1", "armhf", "1.0-1", "install ok installed");
    s += "\n";
    s += &stanza("libbar1", "arm64", "2.0", "install ok installed");
    s += "\n";
    s += &stanza("libbar1", "armhf", "2.0", "install ok installed");
    s += "\n";
    s += &stanza("zz", "all", "1", "install ok installed");
    s += "\n";
    s += &stanza("old", "all", "1", "deinstall ok config-files");
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    let b = db.by_name();
    assert_eq!(b.ambiguous, vec!["libfoo1"]);
    let names: Vec<(&str, &str)> = b
        .installed
        .iter()
        .map(|(n, v)| (n.as_str(), v.as_str()))
        .collect();
    assert_eq!(names, vec![("libbar1", "2.0"), ("zz", "1")]);
    // Agrees with installed() for every name.
    for n in ["libfoo1", "libbar1", "zz", "old"] {
        match db.installed(n) {
            Ok(v) => assert_eq!(v, b.installed.get(n).map(String::as_str), "{n}"),
            Err(e) => {
                assert_eq!(e.code, "ambiguous_arch");
                assert!(b.ambiguous.iter().any(|a| a == n));
            }
        }
    }
}

/// The entries dpkg left part-way: every package state dpkg(1) lists as
/// not finished, and the `reinstreq` flag whatever the state; never the
/// finished states (`installed`, `config-files`, `not-installed`) with
/// the flag `ok`. Fixtures written from dpkg(1) "Package states" and
/// "Package flags" and the `Status` field (want flag status) only.
#[test]
fn interrupted_entries_are_counted() {
    let db = parse_dpkg_status(SAMPLE.as_bytes()).unwrap();
    assert_eq!(db.interrupted_count(), 0);
    assert_eq!(Db::default().interrupted_count(), 0);
    let unfinished = [
        "half-installed",
        "unpacked",
        "half-configured",
        "triggers-awaited",
        "triggers-pending",
    ];
    for want in ["install", "hold", "deinstall", "purge", "unknown"] {
        for state in unfinished {
            let s = stanza("aa", "amd64", "1.0", &format!("{want} ok {state}"));
            let db = parse_dpkg_status(s.as_bytes()).unwrap();
            assert_eq!(db.interrupted_count(), 1, "{want} {state}");
        }
        for state in ["installed", "config-files", "not-installed"] {
            let s = stanza("aa", "amd64", "1.0", &format!("{want} ok {state}"));
            let db = parse_dpkg_status(s.as_bytes()).unwrap();
            assert_eq!(db.interrupted_count(), 0, "{want} {state}");
            // The flag alone: must be reinstalled.
            let s = stanza("aa", "amd64", "1.0", &format!("{want} reinstreq {state}"));
            let db = parse_dpkg_status(s.as_bytes()).unwrap();
            assert_eq!(db.interrupted_count(), 1, "{want} reinstreq {state}");
        }
    }
    // Each entry once, even with both the flag and a part-way state.
    let s = stanza("aa", "amd64", "1.0", "install reinstreq half-installed");
    assert_eq!(
        parse_dpkg_status(s.as_bytes()).unwrap().interrupted_count(),
        1
    );
    // Counted across entries and architectures; installed ones are not.
    let s = [
        stanza("aa", "amd64", "1.0", "install ok unpacked"),
        stanza("aa", "i386", "1.0", "install ok half-configured"),
        stanza("bb", "amd64", "2.0", "install ok installed"),
        stanza("cc", "all", "3.0", "install ok triggers-pending"),
    ]
    .join("\n");
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(db.interrupted_count(), 3);
    assert_eq!(db.installed_count(), 1);
    // A status this parser does not know still refuses the whole file:
    // never counted as finished.
    assert_eq!(
        code(&stanza("aa", "amd64", "1.0", "install ok half-done")),
        "bad_status"
    );
}

/// A half-configured entry is read as not installed, as before, and its
/// state is kept apart so that it can be shown. Fixtures written from
/// dpkg(1) "Package states" and "Package flags" only.
#[test]
fn half_configured_entry_shows_its_state() {
    let s = stanza("demo", "amd64", "1.0-1", "install ok half-configured");
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    let seen: Vec<Partway<'_>> = db.partway().collect();
    assert_eq!(
        seen,
        [Partway {
            name: "demo",
            arch: Some("amd64"),
            version: Some("1.0-1"),
            state: PartwayState::HalfConfigured,
            reinstreq: false,
        }]
    );
    assert_eq!(seen[0].state.as_str(), "half-configured");
    assert_eq!(seen[0].state.to_string(), "half-configured");
    // Still not installed: no version, not in the entries or the hash.
    assert_eq!(db.installed("demo"), Ok(None));
    assert_eq!(db.installed_arch("demo", "amd64"), None);
    assert_eq!(db.entries().count(), 0);
    assert_eq!(db.installed_count(), 0);
    assert!(db.by_name().installed.is_empty());
    assert_eq!(db.inventory_hash(), Db::default().inventory_hash());
    assert_eq!(db.interrupted_count(), 1);
    assert!(db.held().is_empty());
    assert_eq!(db.partway_of("demo").count(), 1);
    assert_eq!(db.partway_of("other").count(), 0);
}

/// Every part-way state of dpkg(1) is kept with its own word, whatever the
/// selection; the finished states never are, not even with `reinstreq`.
#[test]
fn partway_states_are_kept_and_finished_ones_are_not() {
    let words: Vec<&str> = PartwayState::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(
        words,
        [
            "half-installed",
            "unpacked",
            "half-configured",
            "triggers-awaited",
            "triggers-pending",
        ]
    );
    for want in ["install", "hold", "deinstall", "purge", "unknown"] {
        for state in PartwayState::ALL {
            assert_eq!(PartwayState::from_word(state.as_str()), Some(state));
            let s = stanza("aa", "amd64", "1.0", &format!("{want} ok {state}"));
            let db = parse_dpkg_status(s.as_bytes()).unwrap();
            let seen: Vec<PartwayState> = db.partway().map(|p| p.state).collect();
            assert_eq!(seen, [state], "{want} {state}");
            assert_eq!(db.installed("aa"), Ok(None), "{want} {state}");
            assert_eq!(db.held().len(), usize::from(want == "hold"));
        }
        for state in ["installed", "config-files", "not-installed"] {
            assert_eq!(PartwayState::from_word(state), None);
            for flag in ["ok", "reinstreq"] {
                let s = stanza("aa", "amd64", "1.0", &format!("{want} {flag} {state}"));
                let db = parse_dpkg_status(s.as_bytes()).unwrap();
                assert_eq!(db.partway().count(), 0, "{want} {flag} {state}");
            }
        }
    }
    // Only exact words: no case folding, no part of a word.
    for word in ["Half-configured", "half-configure", "configured", ""] {
        assert_eq!(PartwayState::from_word(word), None, "{word}");
    }
}

/// A part-way state with the `reinstreq` flag: the state is kept with the
/// flag, the entry is still not installed and is counted once.
#[test]
fn partway_state_with_reinstreq() {
    let s = stanza(
        "demo",
        "amd64",
        "1.0-1",
        "install reinstreq half-configured",
    );
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    let seen: Vec<Partway<'_>> = db.partway().collect();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].state, PartwayState::HalfConfigured);
    assert!(seen[0].reinstreq);
    assert_eq!(db.installed("demo"), Ok(None));
    assert_eq!(db.installed_count(), 0);
    assert_eq!(db.interrupted_count(), 1);
}

/// Part-way entries beside installed ones: sorted, one per entry, with or
/// without `Architecture` and `Version`, and the installed answers and
/// the hash exactly as for the installed entries alone.
#[test]
fn partway_entries_beside_installed_ones() {
    let s = [
        stanza("cc", "all", "3.0", "install ok triggers-pending"),
        stanza("aa", "amd64", "1.0", "install ok installed"),
        stanza("aa", "i386", "1.1", "install ok half-configured"),
        "Package: bb\nStatus: install reinstreq half-installed\n".to_string(),
        stanza("dd", "amd64", "4.0", "install reinstreq installed"),
    ]
    .join("\n");
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    let seen: Vec<String> = db
        .partway()
        .map(|p| {
            let arch = p.arch.unwrap_or("-");
            let version = p.version.unwrap_or("-");
            format!("{} {arch} {version} {} {}", p.name, p.state, p.reinstreq)
        })
        .collect();
    assert_eq!(
        seen,
        [
            "aa i386 1.1 half-configured false",
            "bb - - half-installed true",
            "cc all 3.0 triggers-pending false",
        ]
    );
    assert_eq!(db.installed("aa"), Ok(Some("1.0")));
    assert_eq!(db.installed("dd"), Ok(Some("4.0")));
    assert_eq!(db.installed_count(), 2);
    assert_eq!(db.interrupted_count(), 4);
    let only = [
        stanza("aa", "amd64", "1.0", "install ok installed"),
        stanza("dd", "amd64", "4.0", "install ok installed"),
    ]
    .join("\n");
    let only = parse_dpkg_status(only.as_bytes()).unwrap();
    assert_eq!(db.inventory_hash(), only.inventory_hash());
    assert_eq!(db.by_name(), only.by_name());
    let of_aa: Vec<Option<&str>> = db.partway_of("aa").map(|p| p.arch).collect();
    assert_eq!(of_aa, [Some("i386")]);
    assert_eq!(Db::default().partway().count(), 0);
}

/// The updates journal: every entry but `.` and `..` is a record dpkg
/// has not merged, whatever its name; an empty or missing directory
/// (no names) is none.
#[test]
fn updates_journal_entries_are_counted() {
    let none: [&[u8]; 0] = [];
    assert_eq!(updates_pending(none), 0);
    assert_eq!(updates_pending([b".".as_slice(), b"..".as_slice()]), 0);
    assert_eq!(
        updates_pending([
            b".".as_slice(),
            b"..".as_slice(),
            b"0000".as_slice(),
            b"0001".as_slice(),
        ]),
        2
    );
    // Any name counts: never skipped as unknown.
    assert_eq!(updates_pending([b"tmp.i".as_slice(), b"x".as_slice()]), 2);
}

/// `stanza` with a `Source` line.
fn with_source(name: &str, version: &str, source: &str) -> String {
    format!(
        "{}Source: {source}\n",
        stanza(name, "amd64", version, "install ok installed")
    )
}

/// A known source.
fn known<'a>(name: &'a str, version: &'a str) -> Option<SourceState<'a>> {
    Some(SourceState::Known(SourceOf { name, version }))
}

#[test]
fn source_defaults_to_the_binary_name_and_version() {
    let s = stanza(
        "pezate-demo-bin",
        "amd64",
        "1:2.0-1",
        "install ok installed",
    );
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(
        db.source_arch("pezate-demo-bin", "amd64"),
        known("pezate-demo-bin", "1:2.0-1")
    );
    assert_eq!(db.source_arch("pezate-demo-bin", "i386"), None);
    assert_eq!(db.source_arch("pezate-demo-other", "amd64"), None);
    assert_eq!(db.unknown_sources(), 0);
}

#[test]
fn source_name_and_version_are_read() {
    let mut s = with_source("pezate-demo-lib1", "2.0-1", "pezate-demo-src");
    s += "\n";
    // A rebuild of the same source (a binNMU): the binary version has a
    // `+b1` suffix and the source version is given.
    s += &with_source("pezate-demo-tools", "2.0-1+b1", "pezate-demo-src (2.0-1)");
    s += "\n";
    s += &with_source("pezate-demo-data", "3:1.0-2", "pezate-demo-src2 (1:0.9-1)");
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    let of = |n: &str| db.source_arch(n, "amd64");
    assert_eq!(of("pezate-demo-lib1"), known("pezate-demo-src", "2.0-1"));
    assert_eq!(of("pezate-demo-tools"), known("pezate-demo-src", "2.0-1"));
    assert_eq!(of("pezate-demo-data"), known("pezate-demo-src2", "1:0.9-1"));
    // The installed binary versions are unchanged.
    assert_eq!(db.installed("pezate-demo-tools").unwrap(), Some("2.0-1+b1"));
    let all: Vec<_> = db.sources().collect();
    assert_eq!(
        all,
        vec![
            (
                "pezate-demo-data",
                "amd64",
                known("pezate-demo-src2", "1:0.9-1").unwrap()
            ),
            (
                "pezate-demo-lib1",
                "amd64",
                known("pezate-demo-src", "2.0-1").unwrap()
            ),
            (
                "pezate-demo-tools",
                "amd64",
                known("pezate-demo-src", "2.0-1").unwrap()
            ),
        ]
    );
    assert_eq!(db.unknown_sources(), 0);
}

#[test]
fn source_field_name_ignores_case_and_blanks_are_trimmed() {
    let s = format!(
        "{}SOURCE: \t pezate-demo-src (1.0-1) \t\n",
        stanza(
            "pezate-demo-bin",
            "amd64",
            "1.0-1+b2",
            "install ok installed"
        )
    );
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(
        db.source_arch("pezate-demo-bin", "amd64"),
        known("pezate-demo-src", "1.0-1")
    );
}

#[test]
fn source_does_not_change_the_inventory_hash() {
    let plain = stanza("pezate-demo-bin", "amd64", "1.0-1", "install ok installed");
    let a = parse_dpkg_status(plain.as_bytes()).unwrap();
    for source in ["pezate-demo-src (1.0-1)", "Bad source"] {
        let sourced = with_source("pezate-demo-bin", "1.0-1", source);
        let b = parse_dpkg_status(sourced.as_bytes()).unwrap();
        assert_eq!(a.inventory_hash(), b.inventory_hash(), "{source:?}");
    }
}

/// Every shape of `Source` that is not `name` or `name (version)`, or not
/// one line of at most `MAX_FIELD_LEN` bytes of UTF-8 given once, makes
/// the installed entry's source unknown, and the database is still read.
#[test]
fn invalid_source_is_unknown() {
    let long = format!("pezate-demo-{}", "s".repeat(MAX_FIELD_LEN));
    let mut cases: Vec<Vec<u8>> = [
        "",
        "P",
        "Pezate-demo-src",
        "-pezate-demo-src",
        "pezate_demo_src",
        "pezate-demo-src (",
        "pezate-demo-src ()",
        "pezate-demo-src (a1.0)",
        "pezate-demo-src (1.0-)",
        "pezate-demo-src (1.0 )",
        "pezate-demo-src ( 1.0)",
        "pezate-demo-src (1.0",
        "pezate-demo-src 1.0)",
        "pezate-demo-src 1.0",
        "pezate-demo-src  (1.0)",
        "pezate-demo-src\t(1.0)",
        "pezate-demo-src (1.0) extra",
        "pezate-demo-src (1.0)(2.0)",
        "pezate-demo-src extra (1.0)",
        "(1.0)",
        " (1.0)",
        long.as_str(),
        // Twice, whatever the case.
        "pezate-demo-src\nsource: pezate-demo-other",
        // On more than one line.
        "pezate-demo-src\n (1.0)",
    ]
    .iter()
    .map(|bad| with_source("pezate-demo-bin", "1.0", bad).into_bytes())
    .collect();
    // Not UTF-8.
    let mut latin1 = with_source("pezate-demo-bin", "1.0", "pezate-demo-").into_bytes();
    latin1.insert(latin1.len() - 1, 0xe9);
    cases.push(latin1);
    for bytes in &cases {
        let s = String::from_utf8_lossy(bytes);
        let db = parse_dpkg_status(bytes).unwrap_or_else(|e| panic!("{s:?}: {e}"));
        assert_eq!(
            db.source_arch("pezate-demo-bin", "amd64"),
            Some(SourceState::Unknown),
            "{s:?}"
        );
        assert_eq!(db.unknown_sources(), 1, "{s:?}");
        assert_eq!(db.installed("pezate-demo-bin").unwrap(), Some("1.0"));
    }
}

#[test]
fn bad_source_on_an_entry_not_installed_is_ignored() {
    let mut s = String::new();
    for bad in [
        "Bad",
        "pezate-demo-src (1.0) extra",
        "pezate-demo-src\n (1.0)",
    ] {
        s += &format!(
            "{}Source: {bad}\n\n",
            stanza(
                "pezate-demo-gone",
                "amd64",
                "1.0",
                "deinstall ok config-files"
            )
        );
    }
    let mut bytes = s.into_bytes();
    bytes.extend_from_slice(
        b"Package: pezate-demo-old\nStatus: purge ok not-installed\nSource: \xe9\n\n",
    );
    bytes.extend_from_slice(
        stanza("pezate-demo-bin", "amd64", "1.0", "install ok installed").as_bytes(),
    );
    let db = parse_dpkg_status(&bytes).unwrap();
    assert_eq!(db.source_arch("pezate-demo-gone", "amd64"), None);
    assert_eq!(db.unknown_sources(), 0);
    assert_eq!(db.installed_count(), 1);
    assert_eq!(
        db.source_arch("pezate-demo-bin", "amd64"),
        known("pezate-demo-bin", "1.0")
    );
}

#[test]
fn one_unknown_source_leaves_the_other_entries_alone() {
    let mut s = with_source("pezate-demo-lib1", "2.0-1", "pezate-demo-src");
    s += "\n";
    s += &with_source("pezate-demo-odd", "1.0", "pezate-demo-odd (1.0) extra");
    s += "\n";
    s += &with_source("pezate-demo-tools", "2.0-1+b1", "pezate-demo-src (2.0-1)");
    s += "\n";
    s += &stanza("pezate-demo-plain", "amd64", "4.0", "hold ok installed");
    let db = parse_dpkg_status(s.as_bytes()).unwrap();
    assert_eq!(db.installed_count(), 4);
    assert_eq!(db.unknown_sources(), 1);
    assert_eq!(db.held(), vec!["pezate-demo-plain".to_string()]);
    let all: Vec<_> = db.sources().collect();
    assert_eq!(
        all,
        vec![
            (
                "pezate-demo-lib1",
                "amd64",
                known("pezate-demo-src", "2.0-1").unwrap()
            ),
            ("pezate-demo-odd", "amd64", SourceState::Unknown),
            (
                "pezate-demo-plain",
                "amd64",
                known("pezate-demo-plain", "4.0").unwrap()
            ),
            (
                "pezate-demo-tools",
                "amd64",
                known("pezate-demo-src", "2.0-1").unwrap()
            ),
        ]
    );
    // The other fields keep their strictness.
    s += "\n";
    s += &stanza("Bad", "amd64", "1.0", "install ok installed");
    assert_eq!(code(&s), "bad_name");
}

/// A journal record replaces the status record with the same Package and
/// Architecture; later files replace earlier ones; a record that is no
/// longer part way drops the name; other architectures and names stay.
#[test]
fn journal_records_replace_status_records_in_order() {
    let status = parse_dpkg_status(
        b"Package: nginx\nStatus: install ok unpacked\nArchitecture: amd64\nVersion: 1.24.0-2\n\n\
          Package: libbar2\nStatus: install ok unpacked\nArchitecture: i386\nVersion: 2.0\n\n\
          Package: curl\nStatus: install ok half-configured\nArchitecture: amd64\nVersion: 8.0-1\n\n\
          Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.3\n",
    )
    .unwrap();
    let mut view = JournalView::new(&status);
    let only: Vec<(String, PartwayState)> = view.partway_by_name().into_iter().collect();
    assert_eq!(
        only,
        vec![
            ("curl".to_string(), PartwayState::HalfConfigured),
            ("libbar2".to_string(), PartwayState::Unpacked),
            ("nginx".to_string(), PartwayState::Unpacked),
        ]
    );
    // First file: nginx goes on to half-configured, curl finishes.
    let one = parse_dpkg_status(
        b"Package: nginx\nStatus: install ok half-configured\nArchitecture: amd64\n\
          Version: 1.24.0-2\n\n\
          Package: curl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 8.0-1\n",
    )
    .unwrap();
    view.lay(&one);
    // Second file: zlib1g left part way, and libbar2 for another arch.
    let two = parse_dpkg_status(
        b"Package: zlib1g\nStatus: install ok triggers-pending\nArchitecture: amd64\nVersion: 1.3\n\n\
          Package: libbar2\nStatus: install ok triggers-awaited\nArchitecture: amd64\nVersion: 2.0\n",
    )
    .unwrap();
    view.lay(&two);
    let got: Vec<(String, PartwayState)> = view.partway_by_name().into_iter().collect();
    assert_eq!(
        got,
        vec![
            ("libbar2".to_string(), PartwayState::Unpacked),
            ("nginx".to_string(), PartwayState::HalfConfigured),
            ("zlib1g".to_string(), PartwayState::TriggersPending),
        ]
    );
    // The status database itself is what it was.
    assert_eq!(status.partway().count(), 3);
    assert_eq!(status.installed("curl").unwrap(), None);
    assert_eq!(status.installed("zlib1g").unwrap(), Some("1.3"));
}

/// The least finished state is the first of `ALL`, which is the order
/// the derived comparison uses.
#[test]
fn partway_order_is_the_order_of_all() {
    let mut sorted = PartwayState::ALL;
    sorted.sort();
    assert_eq!(sorted, PartwayState::ALL);
}

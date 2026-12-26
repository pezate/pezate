// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const H1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const H2: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn inrelease(body: &str) -> String {
    format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{body}\
         -----BEGIN PGP SIGNATURE-----\n\nxyz\n-----END PGP SIGNATURE-----\n"
    )
}

#[test]
fn release_sha256_entries() {
    let body = format!(
        "Origin: Example\nSuite: stable\nMD5Sum:\n 0123 10 main/binary-amd64/Packages\n\
         SHA256:\n {H1}   1234 main/binary-amd64/Packages\n {H2} 99 main/binary-i386/Packages.xz\n\
         Description: x\n- Note: dash escaped\n"
    );
    let r = parse_release(inrelease(&body).as_bytes()).unwrap();
    assert_eq!(r.len(), 2);
    let e = &r["main/binary-amd64/Packages"];
    assert_eq!(e.size, 1234);
    assert_eq!(e.sha256, H1);
    // Upper-case hex is folded.
    assert_eq!(r["main/binary-i386/Packages.xz"].sha256, H2.to_lowercase());
    // A plain Release reads the same way.
    assert_eq!(parse_release(body.as_bytes()).unwrap(), r);
}

#[test]
fn release_refusals() {
    let ok = |s: &str| parse_release(s.as_bytes());
    assert_eq!(ok("Origin: x\n").unwrap_err().code, "no_sha256");
    let dup = format!("SHA256:\n {H1} 1 a\n {H1} 2 a\n");
    assert_eq!(ok(&dup).unwrap_err().code, "duplicate_entry");
    assert_eq!(
        ok(&format!("SHA256:\n {H1} 1 ../a\n")).unwrap_err().code,
        "bad_release_entry"
    );
    assert_eq!(
        ok(&format!("SHA256:\n {H1} x a\n")).unwrap_err().code,
        "bad_release_entry"
    );
    assert_eq!(
        ok("SHA256:\n abc 1 a\n").unwrap_err().code,
        "bad_release_entry"
    );
    assert_eq!(
        ok(&format!("SHA256:\n {H1} 1 a\nSHA256:\n"))
            .unwrap_err()
            .code,
        "duplicate_field"
    );
    // A clearsigned message without its signature is not accepted.
    let cut = "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nSHA256:\n";
    assert_eq!(ok(cut).unwrap_err().code, "bad_clearsign");
}

#[test]
fn clearsigned_form() {
    assert!(is_clearsigned(inrelease("Origin: x\n").as_bytes()));
    assert!(is_clearsigned(
        b"-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA512\r\n"
    ));
    // A plain release file parses, but it is not clearsigned.
    let plain = format!("Origin: x\nSHA256:\n {H1} 1 a\n");
    assert!(parse_release(plain.as_bytes()).is_ok());
    assert!(!is_clearsigned(plain.as_bytes()));
    for not in [
        "",
        " -----BEGIN PGP SIGNED MESSAGE-----\n",
        "\n-----BEGIN PGP SIGNED MESSAGE-----\n",
        "-----BEGIN PGP SIGNED MESSAGE----- \n",
        "-----BEGIN PGP MESSAGE-----\n",
        "Origin: x\n-----BEGIN PGP SIGNED MESSAGE-----\n",
    ] {
        assert!(!is_clearsigned(not.as_bytes()), "{not:?}");
    }
}

const PACKAGES: &str = "\
Package: libfoo1
Version: 1.2-3
Architecture: amd64
Description: a library
 more text
 .

Package: foo-doc
Architecture: all
Version: 1:2.0
SHA256: 00

Package: libfoo1
Version: 1.2-3+deb12u1
Architecture: amd64
";

#[test]
fn packages_entries_kept_by_filter() {
    let all = parse_packages(PACKAGES.as_bytes(), |_, _, _| true).unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[1].name, "foo-doc");
    assert_eq!(all[1].arch, "all");
    assert_eq!(all[1].version, "1:2.0");
    let some = parse_packages(PACKAGES.as_bytes(), |n, _, v| {
        n == "libfoo1" && v == "1.2-3"
    })
    .unwrap();
    assert_eq!(
        some,
        vec![ListEntry {
            name: "libfoo1".into(),
            arch: "amd64".into(),
            version: "1.2-3".into()
        }]
    );
}

#[test]
fn packages_refusals() {
    let p = |s: &str| {
        parse_packages(s.as_bytes(), |_, _, _| true)
            .unwrap_err()
            .code
    };
    assert_eq!(p("Package: aa\nVersion: 1\n"), "missing_field");
    assert_eq!(
        p("Package: A\nVersion: 1\nArchitecture: amd64\n"),
        "bad_name"
    );
    assert_eq!(
        p("Package: aa\nVersion: 1 2\nArchitecture: amd64\n"),
        "bad_version"
    );
    assert_eq!(
        p("Package: aa\nVersion: 1\nArchitecture: AMD\n"),
        "bad_arch"
    );
    assert_eq!(p("Package: aa\nPackage: bb\n"), "duplicate_field");
    assert_eq!(p(" continuation first\n"), "bad_line");
    assert_eq!(p("no colon\n"), "bad_line");
}

#[test]
fn arch_from_list_name() {
    assert_eq!(packages_arch("main_binary-amd64_Packages"), Some("amd64"));
    assert_eq!(
        packages_arch("contrib_binary-arm64_Packages"),
        Some("arm64")
    );
    assert_eq!(packages_arch("main_binary-amd64_Packages.lz4"), None);
    assert_eq!(packages_arch("main_i18n_Translation-en"), None);
}

#[test]
fn list_prefixes_as_apt_names_them() {
    let p = |u, s| list_prefix(u, s);
    assert_eq!(
        p("http://deb.debian.org/debian", "bookworm").as_deref(),
        Some("deb.debian.org_debian_dists_bookworm_")
    );
    assert_eq!(
        p("http://deb.debian.org/debian/", "bookworm-updates").as_deref(),
        Some("deb.debian.org_debian_dists_bookworm-updates_")
    );
    assert_eq!(
        p("https://user:pw@repo.example:8080/apt", "stable").as_deref(),
        Some("repo.example:8080_apt_dists_stable_")
    );
    // An underscore in the URI is quoted, so it never looks like a `/`.
    assert_eq!(
        p("http://repo.example/my_repo", "x").as_deref(),
        Some("repo.example_my%5frepo_dists_x_")
    );
    // Flat repository.
    assert_eq!(
        p("http://repo.example/flat", "./").as_deref(),
        Some("repo.example_flat_")
    );
    assert_eq!(p("cdrom:[Debian]/", "bookworm"), None);
    assert_eq!(p("file:///srv/repo", "x"), None);
    assert_eq!(p("http://deb.debian.org/debian", ""), None);
}

#[test]
fn one_line_sources() {
    let s = "\
# comment
deb http://deb.debian.org/debian bookworm main contrib
deb-src http://deb.debian.org/debian bookworm main
deb [arch=amd64 signed-by=/usr/share/keyrings/x.gpg] http://security.debian.org/debian-security bookworm-security main # tail
debx http://nope/ x main
deb
";
    assert_eq!(
        parse_sources_list(s.as_bytes()),
        vec![
            (
                "http://deb.debian.org/debian".to_string(),
                "bookworm".to_string()
            ),
            (
                "http://security.debian.org/debian-security".to_string(),
                "bookworm-security".to_string()
            ),
        ]
    );
}

#[test]
fn deb822_sources() {
    let s = "\
Types: deb deb-src
URIs: http://archive.ubuntu.example/ubuntu/
Suites: noble noble-updates
Components: main
Signed-By: /usr/share/keyrings/x.gpg

# a disabled one
Types: deb
URIs: http://other.example/
Suites: x
Enabled: no

Types: deb-src
URIs: http://src.example/
Suites: y
";
    let got = parse_deb822_sources(s.as_bytes());
    assert_eq!(got.len(), 2);
    assert_eq!(got[1].1, "noble-updates");
}

#[test]
fn pins_names_and_patterns() {
    let mut p = Pins::default();
    add_pins(
        b"Package: libfoo1 libbar2:amd64\nPin: version 1.*\nPin-Priority: 1001\n\n\
          Explanation: Package: notthis\n",
        &mut p,
    );
    assert_eq!(
        p.names.iter().cloned().collect::<Vec<_>>(),
        vec!["libbar2".to_string(), "libfoo1".to_string()]
    );
    assert!(!p.pattern);
    for pat in [
        "Package: *\n",
        "Package: lib*\n",
        "Package: /^lib/\n",
        "Package: src:foo\n",
    ] {
        let mut p = Pins::default();
        add_pins(pat.as_bytes(), &mut p);
        assert!(p.pattern, "{pat}");
    }
    let mut p = Pins::default();
    add_pins(b"Package: \xff\n", &mut p);
    assert!(p.pattern);
}

#[test]
fn md5sums_lines() {
    let s = "d41d8cd98f00b204e9800998ecf8427e  usr/bin/foo\n\
             0cc175b9c0f1b6a831c399e269772661  usr/share/doc/foo/a b\n";
    let m = parse_md5sums(s.as_bytes(), 10).unwrap();
    assert_eq!(m.len(), 2);
    assert_eq!(m[0].0, "usr/bin/foo");
    assert_eq!(m[0].1, crate::md5::md5(b""));
    assert_eq!(m[1].0, "usr/share/doc/foo/a b");
    assert_eq!(
        parse_md5sums(s.as_bytes(), 1).unwrap_err().code,
        "too_many_files"
    );
    let bad = |p: &str| {
        let s = format!("d41d8cd98f00b204e9800998ecf8427e  {p}\n");
        parse_md5sums(s.as_bytes(), 10).unwrap_err().code
    };
    assert_eq!(bad("usr/../etc/shadow"), "bad_path");
    assert_eq!(bad("/etc/shadow"), "bad_path");
    assert_eq!(bad("usr//bin"), "bad_path");
    assert_eq!(bad("./usr/bin"), "bad_path");
    assert_eq!(
        parse_md5sums(b"zz1d8cd98f00b204e9800998ecf8427e  a\n", 10)
            .unwrap_err()
            .code,
        "bad_line"
    );
}

// Values written from deb-conffiles(5) and the Debian Policy Manual
// (appendix on configuration files): an optional leading flag, then
// whitespace, then an absolute path; trailing whitespace is trimmed.
#[test]
fn conffile_line_grammar() {
    assert_eq!(
        parse_conffile_line("/etc/qux.cfg"),
        Some(("/etc/qux.cfg", false))
    );
    assert_eq!(
        parse_conffile_line("remove-on-upgrade /etc/qux/legacy.cfg"),
        Some(("/etc/qux/legacy.cfg", true))
    );
    assert_eq!(
        parse_conffile_line("remove-on-upgrade\t  /etc/qux/tabbed"),
        Some(("/etc/qux/tabbed", true))
    );
    assert_eq!(
        parse_conffile_line("/etc/qux.cfg  \t"),
        Some(("/etc/qux.cfg", false))
    );
    assert_eq!(
        parse_conffile_line("remove-on-upgrade /etc/q.d/a \t "),
        Some(("/etc/q.d/a", true))
    );
    // An unknown flag is never a path, nor is what follows it.
    assert_eq!(parse_conffile_line("keep-forever /etc/qux.cfg"), None);
    assert_eq!(parse_conffile_line("Remove-On-Upgrade /etc/qux.cfg"), None);
    // A flag needs a path after it.
    assert_eq!(parse_conffile_line("remove-on-upgrade"), None);
    assert_eq!(parse_conffile_line("remove-on-upgrade   "), None);
    assert_eq!(parse_conffile_line("remove-on-upgrade etc/qux.cfg"), None);
    // Empty, whitespace-only, leading whitespace, relative.
    assert_eq!(parse_conffile_line(""), None);
    assert_eq!(parse_conffile_line(" \t "), None);
    assert_eq!(parse_conffile_line(" /etc/qux.cfg"), None);
    assert_eq!(parse_conffile_line("etc/qux.cfg"), None);
    // Control characters and over-long paths.
    assert_eq!(parse_conffile_line("/etc/q\u{1b}[2J"), None);
    let long = format!("/{}", "q".repeat(MAX_LIST_PATH));
    assert_eq!(parse_conffile_line(&long), None);
    let edge = format!("/{}", "q".repeat(MAX_LIST_PATH - 1));
    assert_eq!(parse_conffile_line(&edge), Some((edge.as_str(), false)));
    // Whitespace inside a path: never one path holding a flag or a space.
    for l in [
        "/etc/qux/old remove-on-upgrade",
        "/etc/qux/two words.cfg",
        "/etc/qux/tab\there",
        "remove-on-upgrade /etc/qux/a b",
        "/etc/qux/nbsp\u{a0}x",
        "/etc/qux/ideo\u{3000}x",
        "/etc/qux/em\u{2003}x",
    ] {
        assert_eq!(parse_conffile_line(l), None, "{l:?}");
    }
}

#[test]
fn conffile_line_refuses_invisible_characters() {
    // One of each class: bidirectional embeddings and overrides,
    // bidirectional isolates, directional marks, zero-width characters,
    // the byte order mark, the soft hyphen, line and paragraph separators.
    let classes: &[&[char]] = &[
        &['\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}'],
        &['\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}'],
        &['\u{200E}', '\u{200F}'],
        &['\u{200B}', '\u{200C}', '\u{200D}'],
        &['\u{FEFF}'],
        &['\u{00AD}'],
        &['\u{2028}', '\u{2029}'],
    ];
    for class in classes {
        for &c in *class {
            assert!(CONFFILE_INVISIBLE.contains(&c) || c.is_whitespace());
            for l in [
                format!("/etc/qux{c}.cfg"),
                format!("/etc/qux.cfg{c}"),
                format!("remove-on-upgrade /etc/{c}qux"),
            ] {
                assert_eq!(parse_conffile_line(&l), None, "{l:?}");
            }
        }
    }
    // C1 controls too, and plain non-ASCII letters stay paths.
    assert_eq!(parse_conffile_line("/etc/q\u{85}x"), None);
    assert_eq!(parse_conffile_line("/etc/q\u{9b}x"), None);
    assert_eq!(
        parse_conffile_line("/etc/caf\u{e9}.cfg"),
        Some(("/etc/caf\u{e9}.cfg", false))
    );
}

#[test]
fn conffiles_lines() {
    let c = read_conffiles(
        b"/etc/qux.cfg\n\
          remove-on-upgrade /etc/qux/legacy.cfg\n\
          mystery-flag /etc/qux/unknown.cfg\n\
          \n   \n\
          relative/qux.cfg\n\
          /etc/qux/spaces.cfg   \r\n\
          /etc/\xff\xfe.cfg\n\
          remove-on-upgrade /etc/\xc3\n\
          /etc/qux/last.cfg",
    );
    let want: BTreeSet<String> = [
        "/etc/qux.cfg",
        "/etc/qux/last.cfg",
        "/etc/qux/legacy.cfg",
        "/etc/qux/spaces.cfg",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert_eq!(c.paths, want);
    // The unknown flag, the relative path and the two non-UTF-8 lines;
    // the blank and whitespace-only lines are not counted.
    assert_eq!(c.unread, 4);
    let c = read_conffiles(b"/etc/qux/old remove-on-upgrade\n/etc/q\xe2\x80\xaex\n/etc/ok\n");
    assert_eq!(c.paths.len(), 1);
    assert_eq!(c.unread, 2);
    assert_eq!(read_conffiles(b""), Conffiles::default());
    assert_eq!(read_conffiles(b"\n \t\n\r\n"), Conffiles::default());
    assert!(!c.unreadable);
    // Over the cap: no paths, no count, and said to be unreadable. At the
    // cap it is read.
    assert_eq!(
        read_conffiles(&vec![b'/'; MAX_SMALL + 1]),
        Conffiles {
            unreadable: true,
            ..Conffiles::default()
        }
    );
    let mut at_cap = b"/etc/qux.cfg\n".to_vec();
    at_cap.resize(MAX_SMALL, b'\n');
    let c = read_conffiles(&at_cap);
    assert_eq!((c.paths.len(), c.unread, c.unreadable), (1, 0, false));
}

#[test]
fn ledger_round_trip_and_corruption() {
    let mut seen = BTreeSet::new();
    seen.insert((
        "libfoo1".to_string(),
        "amd64".to_string(),
        "1.2-3".to_string(),
        "deb.debian.org_debian_dists_bookworm_".to_string(),
    ));
    let bytes = render_ledger(&seen);
    assert_eq!(parse_ledger(&bytes), Some(seen));
    assert_eq!(parse_ledger(b""), None);
    assert_eq!(parse_ledger(b"pezate-seen-versions: 3\n"), None);
    // Format 1 could hold versions from unsigned lists: not read.
    assert_eq!(parse_ledger(b"pezate-seen-versions: 1\n"), None);
    let old = String::from_utf8(bytes.clone()).unwrap().replacen(
        LEDGER_HEADER,
        "pezate-seen-versions: 1",
        1,
    );
    assert_eq!(parse_ledger(old.as_bytes()), None);
    let mut bad = bytes.clone();
    bad.extend_from_slice(b"x\ty\n");
    assert_eq!(parse_ledger(&bad), None);
    let mut bad = bytes;
    bad.extend_from_slice(b"libfoo1\tamd64\t1.0\tbad/prefix\n");
    assert_eq!(parse_ledger(&bad), None);
}

#[test]
fn hashes() {
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

// Release fields and preferences records. Expected values are written
// from apt_preferences(5) and sources.list(5).

#[test]
fn release_info_fields() {
    let body = format!(
        "Origin: Example OS\nlabel: Example\nSuite: stable-security\nArchive: stable\n\
         Codename: alpha\nComponents: main  updates/contrib\nDate: x\n\
         SHA256:\n {H1} 1 main/binary-amd64/Packages\n- Note: dash escaped\n"
    );
    let i = parse_release_info(inrelease(&body).as_bytes()).unwrap();
    assert_eq!(i.origin.as_deref(), Some("Example OS"));
    assert_eq!(i.label.as_deref(), Some("Example"));
    assert_eq!(i.suite.as_deref(), Some("stable-security"));
    assert_eq!(i.archive.as_deref(), Some("stable"));
    assert_eq!(i.codename.as_deref(), Some("alpha"));
    assert_eq!(i.components, vec!["main", "updates/contrib"]);
    // A plain Release reads the same; the existing parser is unchanged.
    assert_eq!(parse_release_info(body.as_bytes()).unwrap(), i);
    assert_eq!(parse_release(body.as_bytes()).unwrap().len(), 1);
    // Absent and empty fields are None; no SHA256 is fine here.
    let i = parse_release_info(b"Origin:\nSuite: x\n").unwrap();
    assert_eq!(i.origin, None);
    assert_eq!(i.label, None);
    assert!(i.components.is_empty());
}

#[test]
fn release_info_refusals() {
    let code = |s: &[u8]| parse_release_info(s).unwrap_err().code;
    assert_eq!(code(b"Origin: a\norigin: b\n"), "duplicate_field");
    assert_eq!(code(b"Origin: a\n more\n"), "bad_release_field");
    assert_eq!(code(b"Origin: caf\xc3\xa9\n"), "bad_release_field");
    assert_eq!(code(b"Label: a\tb\n"), "bad_release_field");
    let long = format!("Suite: {}\n", "a".repeat(MAX_PREFIX + 1));
    assert_eq!(code(long.as_bytes()), "bad_release_field");
    let many = format!("Components: {}\n", "c ".repeat(MAX_COMPONENTS + 1));
    assert_eq!(code(many.as_bytes()), "bad_release_field");
    assert_eq!(code(b"no colon here\n"), "bad_line");
    assert_eq!(
        code(b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: a\n"),
        "bad_clearsign"
    );
    let big = vec![b'a'; MAX_RELEASE + 1];
    assert_eq!(code(&big), "too_large");
}

fn rel(terms: &[(PinKey, &str)]) -> Selector {
    Selector::Release(terms.iter().map(|(k, v)| (*k, v.to_string())).collect())
}

#[test]
fn selectors() {
    use PinKey::*;
    assert_eq!(
        parse_selector("release o=Example"),
        rel(&[(Origin, "Example")])
    );
    assert_eq!(
        parse_selector(" release a=stable ,n=alpha,l=X, c=main "),
        rel(&[
            (Archive, "stable"),
            (Codename, "alpha"),
            (Label, "X"),
            (Component, "main")
        ])
    );
    for bad in [
        "release v=12",
        "release 12",
        "release unstable",
        "release",
        "release a=stable, a=testing",
        "release o=\"Example\"",
        "release n=alpha*",
        "release n=al?ha",
        "release n=/alpha/",
        "release a=",
        "release O=Example",
        "release o=Exa mple",
        "release a=stable,",
        "Release o=Example",
        "releaseo=Example",
        // `origin` with anything but one plain host name.
        "origin",
        "origin ",
        "origin \"\"",
        "origin \"a b\"",
        "origin a b",
        "origin a,b",
        "origin \"ftp.example.org\" extra",
        "origin \"ftp.example.org",
        "origin ftp.example.org\"",
        "origin \"\"ftp.example.org\"\"",
        "origin 'ftp.example.org'",
        "origin ftp.example.org:8080",
        "origin user@ftp.example.org",
        "origin http://ftp.example.org",
        "origin /example/",
        "origin *.example.org",
        "origin ftp.example.?rg",
        "origin .example.org",
        "origin -example.org",
        "origin ftp_example.org",
        "origin ftp.ex\u{e4}mple.org",
        "originftp.example.org",
        "origin=ftp.example.org",
        "Origin ftp.example.org",
        "version 1.*",
        "*",
        "",
    ] {
        assert_eq!(parse_selector(bad), Selector::Unknown, "{bad:?}");
    }
    let many = format!("release {}", vec!["o=x"; MAX_SELECTOR_TERMS + 1].join(","));
    assert_eq!(parse_selector(&many), Selector::Unknown);
    // `origin` with one plain host name, quoted or not, kept as written.
    for (text, host) in [
        ("origin \"ftp.example.org\"", "ftp.example.org"),
        ("origin ftp.example.org", "ftp.example.org"),
        ("  origin\t \"ftp.example.org\"  ", "ftp.example.org"),
        ("origin FTP.Example.ORG", "FTP.Example.ORG"),
        ("origin 192.0.2.7", "192.0.2.7"),
        ("origin localhost", "localhost"),
    ] {
        assert_eq!(
            parse_selector(text),
            Selector::Origin(host.to_string()),
            "{text:?}"
        );
    }
    let long = |n: usize| format!("origin {}", "a".repeat(n));
    assert_eq!(
        parse_selector(&long(MAX_ORIGIN_HOST)),
        Selector::Origin("a".repeat(MAX_ORIGIN_HOST))
    );
    assert_eq!(
        parse_selector(&long(MAX_ORIGIN_HOST + 1)),
        Selector::Unknown
    );
}

#[test]
fn origin_hosts_are_compared_exactly() {
    use HostMatch::*;
    let pin = "repo.example.invalid";
    for (written, want) in [
        ("repo.example.invalid", Same),
        // The same host written another way: not known.
        ("Repo.Example.invalid", Unclear),
        ("REPO.EXAMPLE.INVALID", Unclear),
        ("repo.example.invalid:8080", Unclear),
        ("repo.example.invalid:", Unclear),
        ("user@repo.example.invalid", Unclear),
        ("user:secret@repo.example.invalid", Unclear),
        ("user:p@ss@repo.example.invalid:443", Unclear),
        ("repo.example.invalid.", Unclear),
        // Another host.
        ("other.example.invalid", Other),
        ("repo.example.invalid.evil.invalid", Other),
        ("xrepo.example.invalid", Other),
        ("repo.example.invalid@other.invalid", Other),
        ("other.invalid:8080", Other),
        // No site at all (a local archive): not the pin's host.
        ("", Other),
        // No plain host name.
        ("[2001:db8::1]", Unknown),
        ("[2001:db8::1]:80", Unknown),
        ("repo%2eexample.invalid", Unknown),
        ("repo example", Unknown),
        (".", Unknown),
    ] {
        assert_eq!(origin_host_match(pin, written), want, "{written:?}");
    }
    // The pin's own case is not folded either.
    assert_eq!(origin_host_match("Repo.invalid", "Repo.invalid"), Same);
    assert_eq!(origin_host_match("Repo.invalid", "repo.invalid"), Unclear);
    // Only a pin on a plain host name is known not to select the empty
    // site.
    assert_eq!(origin_host_match("", ""), Same);
    assert_eq!(origin_host_match("not a host", ""), Unknown);
    assert_eq!(origin_host_match(".invalid", ""), Unknown);
}

#[test]
fn list_name_hosts() {
    for (name, host) in [
        (
            "repo.example.invalid_apt_dists_noble_main_binary-amd64_Packages",
            "repo.example.invalid",
        ),
        (
            "repo.example.invalid:8080_apt_dists_noble_InRelease",
            "repo.example.invalid:8080",
        ),
        ("Repo.Example.invalid_dists_x_", "Repo.Example.invalid"),
        ("_srv_repo_._Packages", ""),
        ("lock", "lock"),
        ("", ""),
    ] {
        assert_eq!(list_name_host(name), host, "{name:?}");
    }
    // What `list_prefix` makes is read back.
    let p = list_prefix("http://user:pw@repo.example.invalid:8080/apt", "noble").unwrap();
    assert_eq!(list_name_host(&p), "repo.example.invalid:8080");
}

#[test]
fn uri_authorities_are_found_anywhere_in_a_file() {
    let text = "# deb https://user:pw@old.example.invalid/apt noble main\n\
        deb [arch=amd64 signed-by=/usr/share/keyrings/x.gpg] http://repo.example.invalid:8080/apt noble main\n\
        deb\thttp://Repo.Example.invalid noble main\n\
        Types: deb\nURIs: https://a.example.invalid/ubuntu/ tor+http://b.example.invalid\n\
        deb file:///srv/repo ./\ndeb cdrom:[disc]/ noble main\n\
        URIs: \"http://q.example.invalid\"\nnot a line at all ://x.invalid\n\
        deb http://[2001:db8::1]:80/apt noble main\n";
    assert_eq!(
        uri_authorities(text.as_bytes()).unwrap(),
        [
            "user:pw@old.example.invalid",
            "repo.example.invalid:8080",
            "Repo.Example.invalid",
            "a.example.invalid",
            "b.example.invalid",
            "q.example.invalid",
            "x.invalid",
            "[2001:db8::1]:80",
        ]
    );
    assert_eq!(uri_authorities(b"").unwrap(), Vec::<String>::new());
    assert_eq!(uri_authorities(b"://").unwrap(), Vec::<String>::new());
    assert_eq!(uri_authorities(b"x://h").unwrap(), ["h"]);
    // Bytes that are not UTF-8 are kept as a name no host equals.
    let odd = uri_authorities(b"deb http://h\xff.invalid/ x").unwrap();
    assert_eq!(odd.len(), 1);
    assert_eq!(origin_host_match("h.invalid", &odd[0]), HostMatch::Unknown);
    let many = "http://h.invalid/ ".repeat(MAX_AUTHORITIES + 1);
    assert!(uri_authorities(many.as_bytes()).is_none());
    let most = "http://h.invalid/ ".repeat(MAX_AUTHORITIES);
    assert_eq!(
        uri_authorities(most.as_bytes()).unwrap().len(),
        MAX_AUTHORITIES
    );
}

#[test]
fn schemes_whose_site_is_known() {
    for text in [
        "",
        "\n\n",
        "deb http://h.invalid/apt stable main\n",
        "deb https://user:pw@h.invalid:8443/apt stable main\n",
        "deb tor+http://h.invalid/apt stable main\n",
        "deb tor+https://h.invalid/apt stable main\n",
        "deb ftp://h.invalid/apt stable main\n",
        "deb\t[arch=amd64 signed-by=/usr/share/keyrings/x.gpg]\thttp://[2001:db8::1]:80/a x main\n",
        "Types: deb\nURIs: http://a.invalid/ https://b.invalid:8080/x\nSuites: s\n\
         Components: main\nSigned-By: /usr/share/keyrings/x.gpg\nEnabled: yes\n",
        "URIs: \"http://q.invalid\"\n",
        "URIs:\n http://a.invalid/\n",
        "# deb cdrom:[Example 1.0]/ stable main\ndeb http://h.invalid/ s main\n",
        "#mirror://m.invalid/list\n",
        "deb http://h.invalid/a:b s main\r\n",
        "Signed-By:\n -----BEGIN PGP PUBLIC KEY BLOCK-----\n .\n mDMEaaaa\n =abcd\n",
        // No site: a directory or a disc.
        "deb file:/srv/repo stable main\n",
        "deb file:///srv/repo ./\n",
        "deb [trusted=yes] copy:/srv/repo ./\n",
        "deb cdrom:[Example 1.0 _Stable_ - amd64]/ stable main\n",
        "URIs: http://a.invalid/ file:/srv/repo\n",
        "URIs: http://a.invalid/\n file:/srv/repo\n",
        "deb http://h.invalid/ s main\n # deb file:/srv/repo s main\n",
        "deb http://h.invalid/ s main\ndeb file:/srv/repo s main",
    ] {
        assert!(uri_schemes_known(text.as_bytes()), "{text:?}");
    }
    for text in [
        "deb mirror://m.invalid/list stable main\n",
        "deb mirror+file:/etc/apt/mirrors/x.list stable main\n",
        "deb mirror+http://m.invalid/list stable main\n",
        "deb mirror+https://m.invalid/list stable main\n",
        "deb mirror+copy:/etc/apt/mirrors/x.list stable main\n",
        "deb File:/srv/repo stable main\n",
        "deb xfile:/srv/repo stable main\n",
        "deb cdrom+x:[Example 1.0]/ stable main\n",
        "deb ssh://h.invalid/srv stable main\n",
        "deb rsh://h.invalid/srv stable main\n",
        "deb new-method://h.invalid/x stable main\n",
        "deb HTTP://h.invalid/apt stable main\n",
        "deb Https://h.invalid/apt stable main\n",
        "deb http:/h.invalid/apt stable main\n",
        "deb http:h.invalid stable main\n",
        "deb xhttp://h.invalid/apt stable main\n",
        "deb http+x://h.invalid/apt stable main\n",
        "deb ://h.invalid/apt stable main\n",
        "URIs:http://h.invalid/\n",
        "URIs: http://a.invalid/ mirror+file:/srv/list\n",
        "URIs: http://a.invalid/\n mirror://m.invalid/list\n",
        "deb http://h.invalid/ s main\n # deb mirror://m.invalid/list s main\n",
        "deb http://h.invalid/ s main # mirror+file:/srv/list\n",
        "deb http://h.invalid/ s main\ndeb mirror+file:/srv/list s main",
        "deb [lang=en:de] http://h.invalid/ s main\n",
        "\u{feff}# x\nmirror:/srv\n",
    ] {
        assert!(!uri_schemes_known(text.as_bytes()), "{text:?}");
    }
    assert!(!uri_schemes_known(b"deb mirror\xff://m.invalid/ s main\n"));
}

fn one(s: &str) -> Preferences {
    parse_preferences(s.as_bytes())
}

#[test]
fn preferences_records() {
    use PinKey::*;
    let p = one(
        "# Written by a tool\nExplanation: why\nExplanation: more\nPackage: *\n\
         Pin: release o=ExampleExtra\nPin-Priority: 510\n\n\n\
         Package: libfoo1 libbar2:amd64\nPin: version 1.0\nPin-Priority: 1001\n\n\
         package: libbaz *\npin: release a=stable-security\npin-priority: -1\n",
    );
    assert!(!p.unknown);
    assert_eq!(
        p.names,
        ["libbar2", "libbaz", "libfoo1"]
            .into_iter()
            .map(String::from)
            .collect()
    );
    assert_eq!(
        p.records,
        vec![
            PinRecord {
                selector: rel(&[(Origin, "ExampleExtra")]),
                priority: 510,
                any_package: true,
            },
            PinRecord {
                selector: rel(&[(Archive, "stable-security")]),
                priority: -1,
                any_package: false,
            },
        ]
    );
    // Every pattern kind of Package: is a pattern record.
    for pat in ["*", "lib*", "/^lib/", "src:foo", "foo:Bad_Arch", "foo:"] {
        let p = one(&format!(
            "Package: {pat}\nPin: release o=X\nPin-Priority: 500\n"
        ));
        assert_eq!(p.records.len(), 1, "{pat}");
        assert_eq!(p.records[0].selector, rel(&[(Origin, "X")]), "{pat}");
        assert_eq!(p.records[0].any_package, pat == "*", "{pat}");
    }
    // Only the one word `*` is every package.
    for pat in ["* foo", "foo *", "* *", "*:amd64", "**", "*\t*"] {
        let p = one(&format!(
            "Package: {pat}\nPin: origin h.invalid\nPin-Priority: -1\n"
        ));
        assert_eq!(p.records.len(), 1, "{pat}");
        assert!(!p.records[0].any_package, "{pat}");
    }
    let p = one("Package:  *\t\nPin: origin h.invalid\nPin-Priority: -1\n");
    assert!(p.records[0].any_package);
    // A comment-only file has no record.
    assert_eq!(one("# nothing\n\n"), Preferences::default());
}

#[test]
fn preferences_records_not_understood() {
    let unknown = PinRecord {
        selector: Selector::Unknown,
        priority: 0,
        any_package: false,
    };
    for bad in [
        "Package: *\nPin: release o=X\n",
        "Package: *\nPin-Priority: 500\n",
        "Pin: release o=X\nPin-Priority: 500\n",
        "Package: *\nPackage: *\nPin: release o=X\nPin-Priority: 500\n",
        "Package: *\nPin: release o=X\nPin: release o=Y\nPin-Priority: 500\n",
        "Package: *\nPin: release o=X\nPin-Priority: 500\nPin-Priority: 600\n",
        "Package: *\nPin: release o=X\nPin-Priority: 500\nOther: y\n",
        "Package: *\n more\nPin: release o=X\nPin-Priority: 500\n",
        "Package: *\nno colon\nPin: release o=X\nPin-Priority: 500\n",
        "Package: *\nPin: release o=X\nPin-Priority: high\n",
        "Package: *\nPin: release o=X\nPin-Priority: 99999999999\n",
        "Package: *\nPin: release o=X\nPin-Priority: 1.5\n",
        "Package:\nPin: release o=X\nPin-Priority: 500\n",
        "Explanation: only\n",
        // A record of names only that is not understood counts too.
        "Package: libfoo1\nPin-Priority: 500\n",
    ] {
        assert_eq!(one(bad).records, vec![unknown.clone()], "{bad:?}");
    }
    // A line that is not UTF-8 spoils its record, not the names elsewhere.
    let p =
        parse_preferences(b"Package: \xff\n\nPackage: libok1\nPin: version 1\nPin-Priority: 1\n");
    assert_eq!(p.records, vec![unknown.clone()]);
    assert!(p.names.contains("libok1"));
    // Names are kept from a record that is not understood.
    let p = one("Package: libfoo1 *\nPin: release o=X\n");
    assert!(p.names.contains("libfoo1"));
    // Too many words in Package:.
    let words = vec!["lib*"; MAX_PACKAGE_WORDS + 1].join(" ");
    let p = one(&format!(
        "Package: {words}\nPin: release o=X\nPin-Priority: 500\n"
    ));
    assert_eq!(p.records, vec![unknown.clone()]);
    // An origin selector in a pattern record is kept with its host.
    let p = one("Package: *\nPin: origin ftp.example.org\nPin-Priority: 500\n");
    assert_eq!(
        p.records,
        vec![PinRecord {
            selector: Selector::Origin("ftp.example.org".into()),
            priority: 500,
            any_package: true,
        }]
    );
    // Any other selector in a pattern record is kept as unknown.
    let p = one("Package: *\nPin: version 1.*\nPin-Priority: 500\n");
    assert_eq!(p.records[0].selector, Selector::Unknown);
    assert_eq!(p.records[0].priority, 500);
    assert!(p.records[0].any_package);
    // Twice `Package:`: not understood, whatever the second says.
    let p = one("Package: lib*\nPackage: *\nPin: origin h.invalid\nPin-Priority: -1\n");
    assert_eq!(p.records, vec![unknown.clone()]);
    // Too large, or too many records: the file is not known.
    assert!(parse_preferences(&vec![b'#'; MAX_SMALL + 1]).unknown);
    let rec = "Package: *\nPin: release o=X\nPin-Priority: 1\n\n";
    assert!(one(&rec.repeat(MAX_PREF_RECORDS + 1)).unknown);
    assert!(!one(&rec.repeat(3)).unknown);
}

/// The two records the installer writes: the name-only record is no
/// pattern record (its name is kept); the second is an origin pin on
/// every package with a negative priority.
#[test]
fn the_installers_preferences_file() {
    let p = one(
        "Explanation: Only pezate itself is installed from the pezate repository.\n\
         Explanation: Written by the installer.\n\
         Package: pezate\n\
         Pin: origin \"repo.example.invalid\"\n\
         Pin-Priority: 500\n\
         \n\
         Explanation: Every other package from the pezate repository.\n\
         Package: *\n\
         Pin: origin \"repo.example.invalid\"\n\
         Pin-Priority: -1\n",
    );
    assert!(!p.unknown);
    assert_eq!(p.names, ["pezate".to_string()].into_iter().collect());
    assert_eq!(
        p.records,
        vec![PinRecord {
            selector: Selector::Origin("repo.example.invalid".into()),
            priority: -1,
            any_package: true,
        }]
    );
}

#[test]
fn selector_matching() {
    use PinKey::*;
    let info = ReleaseInfo {
        origin: Some("Example".into()),
        label: Some("Example".into()),
        suite: Some("stable-security".into()),
        archive: Some("stable".into()),
        codename: Some("alpha".into()),
        components: vec!["main".into(), "updates/contrib".into()],
    };
    let t = |terms: &[(PinKey, &str)], c: Option<&str>| {
        let Selector::Release(v) = rel(terms) else {
            unreachable!()
        };
        release_selector_matches(&v, &info, c)
    };
    assert!(t(&[(Origin, "example")], Some("main")));
    assert!(t(&[(Label, "EXAMPLE")], None));
    // a= matches Suite or Archive.
    assert!(t(&[(Archive, "stable")], None));
    assert!(t(&[(Archive, "Stable-Security")], None));
    assert!(t(&[(Codename, "alpha"), (Origin, "Example")], None));
    assert!(!t(&[(Codename, "alpha"), (Origin, "Other")], None));
    assert!(!t(&[(Codename, "beta")], None));
    // c= against the unit's component, its last part, or any when unknown.
    assert!(t(&[(Component, "main")], Some("main")));
    assert!(t(&[(Component, "contrib")], Some("updates/contrib")));
    assert!(!t(&[(Component, "main")], Some("contrib")));
    assert!(t(&[(Component, "main")], None));
    // A field the release file lacks does not match.
    let bare = ReleaseInfo::default();
    assert!(!release_selector_matches(
        &[(Origin, "Example".into())],
        &bare,
        None
    ));
    // An empty selector matches nothing.
    assert!(!release_selector_matches(&[], &info, None));
}

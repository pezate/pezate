// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::*;

fn me() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

/// A temporary directory, removed with its contents on drop, also when
/// the test panics.
struct TmpDir(std::path::PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TmpDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TmpDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!("pezate-hcl-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    TmpDir(d)
}

fn put(dir: &Path, name: &str, text: &str) {
    let p = dir.join(format!("{name}.toml"));
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

#[test]
fn profile_names() {
    for good in ["nginx", "web_1-tls", "0", "_x", &"a".repeat(MAX_NAME)] {
        assert!(is_profile_name(good), "{good}");
    }
    let d = tmp("badname");
    for bad in [
        "",
        "-x",
        "Nginx",
        "a/b",
        "../x",
        "a.b",
        "a b",
        "a@b",
        "a\\x2fb",
        "\u{e9}",
        &"a".repeat(MAX_NAME + 1),
    ] {
        assert!(!is_profile_name(bad), "{bad:?}");
        assert_eq!(load(&d, me(), bad).unwrap_err(), "bad_profile_name");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn command_profiles_parse() {
    assert_eq!(
        parse(b"command = [\"/usr/sbin/nginx\", \"-t\"]\n").unwrap(),
        Check::Command(vec!["/usr/sbin/nginx".into(), "-t".into()])
    );
    parse(b"command = [\"/bin/true\"]\nnet = false\n").unwrap();
    let args: Vec<String> = std::iter::once("\"/bin/true\"".to_string())
        .chain((0..MAX_ARGS).map(|_| "\"x\"".to_string()))
        .collect();
    parse(format!("command = [{}]\n", args.join(",")).as_bytes()).unwrap();
    let over = format!("command = [{}, \"x\"]\n", args.join(","));
    assert_eq!(parse(over.as_bytes()).unwrap_err(), "too_many_args");
    for (text, code) in [
        ("command = []\n", "empty_command"),
        ("command = [\"nginx\", \"-t\"]\n", "program_not_absolute"),
        ("command = [\"./x\"]\n", "program_not_absolute"),
        ("command = [\"/usr/../bin/sh\"]\n", "bad_program_path"),
        ("command = [\"/usr/bin/\"]\n", "bad_program_path"),
        ("command = [\"/bin/true\", \"a\\u0000b\"]\n", "bad_arg"),
        ("command = [\"/bin/true\"]\nnet = true\n", "net_with_command"),
        ("command = \"/bin/true -t\"\n", "bad_profile_toml"),
        ("command = [\"/bin/true\"]\nshell = true\n", "bad_profile_toml"),
        (
            "command = [\"/bin/true\"]\ncommand = [\"/bin/false\"]\n",
            "bad_profile_toml",
        ),
        ("", "no_check"),
        ("net = true\n", "no_check"),
        (
            "net = true\ncommand = [\"/bin/true\"]\nhttp = { port = 80, path = \"/\", expect_status = 200 }\n",
            "command_and_http",
        ),
    ] {
        assert_eq!(parse(text.as_bytes()).unwrap_err(), code, "{text:?}");
    }
    let long = format!("command = [\"/bin/true\", \"{}\"]\n", "a".repeat(4097));
    assert_eq!(parse(long.as_bytes()).unwrap_err(), "bad_arg");
    assert_eq!(parse(b"\xff").unwrap_err(), "profile_not_utf8");
}

#[test]
fn http_profiles_parse() {
    let h = |body: &str| format!("net = true\nhttp = {{ {body} }}\n");
    let ok = parse(h("port = 8080, path = \"/health\", expect_status = 200").as_bytes()).unwrap();
    assert_eq!(
        ok,
        Check::Http(HttpCheck {
            host: "127.0.0.1".parse().unwrap(),
            port: 8080,
            path: "/health".into(),
            expect_status: 200,
            tls: None,
        })
    );
    assert!(ok.net());
    let v6 = parse(h("port = 1, path = \"/\", expect_status = 599, host = \"::1\"").as_bytes());
    let want: std::net::IpAddr = "::1".parse().unwrap();
    assert!(matches!(v6.unwrap(), Check::Http(x) if x.host == want));
    for (body, code) in [
        ("port = 0, path = \"/\", expect_status = 200", "bad_port"),
        (
            "port = 65536, path = \"/\", expect_status = 200",
            "bad_port",
        ),
        ("port = -1, path = \"/\", expect_status = 200", "bad_port"),
        (
            "port = 80, path = \"/\", expect_status = 99",
            "bad_expect_status",
        ),
        (
            "port = 80, path = \"/\", expect_status = 600",
            "bad_expect_status",
        ),
        (
            "port = 80, path = \"x\", expect_status = 200",
            "bad_http_path",
        ),
        (
            "port = 80, path = \"/a b\", expect_status = 200",
            "bad_http_path",
        ),
        (
            "port = 80, path = \"/a\\r\\nX: y\", expect_status = 200",
            "bad_http_path",
        ),
        (
            "port = 80, path = \"/\u{e9}\", expect_status = 200",
            "bad_http_path",
        ),
        (
            "port = 80, path = \"\", expect_status = 200",
            "bad_http_path",
        ),
        (
            "port = 80, path = \"/\", expect_status = 200, host = \"localhost\"",
            "host_not_loopback",
        ),
        (
            "port = 80, path = \"/\", expect_status = 200, host = \"10.0.0.1\"",
            "host_not_loopback",
        ),
        (
            "port = 80, path = \"/\", expect_status = 200, host = \"127.0.0.2\"",
            "host_not_loopback",
        ),
        (
            "port = 80, path = \"/\", expect_status = 200, host = \"[::1]\"",
            "host_not_loopback",
        ),
        (
            "port = 80, path = \"/\", expect_status = 200, follow = true",
            "bad_profile_toml",
        ),
        ("port = 80, path = \"/\"", "bad_profile_toml"),
    ] {
        assert_eq!(parse(h(body).as_bytes()).unwrap_err(), code, "{body}");
    }
    let long = h(&format!(
        "port = 80, path = \"/{}\", expect_status = 200",
        "a".repeat(1024)
    ));
    assert_eq!(parse(long.as_bytes()).unwrap_err(), "bad_http_path");
    for text in [
        "http = { port = 80, path = \"/\", expect_status = 200 }\n",
        "net = false\nhttp = { port = 80, path = \"/\", expect_status = 200 }\n",
    ] {
        assert_eq!(parse(text.as_bytes()).unwrap_err(), "http_needs_net");
    }
}

#[test]
fn profile_file_rules() {
    let d = tmp("file");
    put(&d, "ok", "command = [\"/bin/true\"]\n");
    assert!(read_profile(&d, me(), "ok").is_ok());
    assert_eq!(
        load(&d, me(), "ok").unwrap(),
        Check::Command(vec!["/bin/true".into()])
    );
    // Another owner (root, when the tests do not run as root).
    assert_eq!(
        read_profile(&d, me().wrapping_add(1), "ok").unwrap_err(),
        "profile_dir_writable_by_others"
    );
    let p = d.join("ok.toml");
    for mode in [0o664, 0o646, 0o666, 0o622] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            read_profile(&d, me(), "ok").unwrap_err(),
            "profile_writable_by_others",
            "{mode:o}"
        );
    }
    for mode in [0o644, 0o600, 0o444, 0o640] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        assert!(read_profile(&d, me(), "ok").is_ok(), "{mode:o}");
    }
    // Not through a symlink, and only a regular file.
    std::os::unix::fs::symlink(&p, d.join("link.toml")).unwrap();
    assert_eq!(
        read_profile(&d, me(), "link").unwrap_err(),
        "profile_not_regular"
    );
    std::fs::create_dir(d.join("dir.toml")).unwrap();
    assert_eq!(
        read_profile(&d, me(), "dir").unwrap_err(),
        "profile_not_regular"
    );
    assert_eq!(
        read_profile(&d, me(), "none").unwrap_err(),
        "profile_missing"
    );
    // Size: the limit is accepted, one more byte is not.
    let at = format!(
        "command = [\"/bin/true\"]\n{}",
        "#".repeat(MAX_PROFILE_BYTES - 24)
    );
    assert_eq!(at.len(), MAX_PROFILE_BYTES);
    put(&d, "big", &at);
    assert!(read_profile(&d, me(), "big").is_ok());
    put(&d, "big", &format!("{at}\n"));
    assert_eq!(
        read_profile(&d, me(), "big").unwrap_err(),
        "profile_too_large"
    );
    // Invalid content is the parser's code.
    put(&d, "bad", "command = \"x\"\n");
    assert_eq!(load(&d, me(), "bad").unwrap_err(), "bad_profile_toml");
    // The directory: writable by others, or a symlink, is refused.
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(
        read_profile(&d, me(), "ok").unwrap_err(),
        "profile_dir_writable_by_others"
    );
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    let dl = tmp("file-link");
    let _ = std::fs::remove_dir(&dl);
    std::os::unix::fs::symlink(&d, &dl).unwrap();
    assert_eq!(
        read_profile(&dl, me(), "ok").unwrap_err(),
        "profile_dir_unreadable"
    );
    let _ = std::fs::remove_file(&dl);
    let _ = std::fs::remove_dir_all(&d);
}

/// `load_for_units` also needs the file readable by others, as the units
/// read it as a dynamic user; `load` and `read_profile` do not.
#[test]
fn profile_readable_by_the_units() {
    let d = tmp("units");
    put(&d, "ok", "command = [\"/bin/true\"]\n");
    let p = d.join("ok.toml");
    for mode in [0o644, 0o444, 0o604] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            load_for_units(&d, me(), "ok").unwrap(),
            Check::Command(vec!["/bin/true".into()]),
            "{mode:o}"
        );
    }
    for mode in [0o600, 0o640, 0o400, 0o440] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            load_for_units(&d, me(), "ok").unwrap_err(),
            "profile_not_world_readable",
            "{mode:o}"
        );
        assert!(load(&d, me(), "ok").is_ok(), "{mode:o}");
    }
    // The other rules come first.
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o602)).unwrap();
    assert_eq!(
        load_for_units(&d, me(), "ok").unwrap_err(),
        "profile_writable_by_others"
    );
    assert_eq!(
        load_for_units(&d, me(), "none").unwrap_err(),
        "profile_missing"
    );
    assert_eq!(
        load_for_units(&d, me(), "Bad").unwrap_err(),
        "bad_profile_name"
    );
    let _ = std::fs::remove_dir_all(&d);
}

const PIN_A: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const PIN_B: &str = "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100";

fn tls_profile(tls: &str) -> String {
    format!("net = true\nhttp = {{ port = 8443, path = \"/\", expect_status = 200, tls = {{ {tls} }} }}\n")
}

fn tls_of(tls: &str) -> Result<Tls, &'static str> {
    match parse(tls_profile(tls).as_bytes())? {
        Check::Http(h) => Ok(h.tls.unwrap()),
        Check::Command(_) => panic!("not http"),
    }
}

#[test]
fn tls_profiles_parse() {
    assert_eq!(
        tls_of("server_name = \"www.example.test\"").unwrap(),
        Tls::Name {
            server_name: "www.example.test".into(),
            ca_file: None
        }
    );
    assert_eq!(
        tls_of("server_name = \"app.internal.example\", ca_file = \"/etc/pezate/healthcheck.d/ca/internal.pem\"").unwrap(),
        Tls::Name {
            server_name: "app.internal.example".into(),
            ca_file: Some("/etc/pezate/healthcheck.d/ca/internal.pem".into())
        }
    );
    let mut a = [0u8; 32];
    for (i, b) in a.iter_mut().enumerate() {
        *b = (i as u8 % 16) * 0x11;
    }
    let b: Vec<u8> = a.iter().map(|x| !x).collect();
    assert_eq!(
        tls_of(&format!("spki_sha256 = [\"{PIN_A}\", \"{PIN_B}\"]")).unwrap(),
        Tls::Pins(vec![a, b.try_into().unwrap()])
    );
    let four = format!(
        "spki_sha256 = [\"{PIN_A}\", \"{PIN_B}\", \"{}\", \"{}\"]",
        "1".repeat(64),
        "2".repeat(64)
    );
    assert!(matches!(tls_of(&four).unwrap(), Tls::Pins(p) if p.len() == MAX_PINS));
}

#[test]
fn tls_profiles_refused() {
    let five = format!(
        "spki_sha256 = [{}]",
        (1..=5)
            .map(|d| format!("\"{}\"", d.to_string().repeat(64)))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let cases: Vec<(String, &str)> = vec![
        // Exactly one way to verify, and never none.
        (String::new(), "tls_without_verification"),
        (
            format!("server_name = \"a.test\", spki_sha256 = [\"{PIN_A}\"]"),
            "tls_name_and_pins",
        ),
        (
            format!("server_name = \"a.test\", ca_file = \"/c.pem\", spki_sha256 = [\"{PIN_A}\"]"),
            "tls_name_and_pins",
        ),
        ("ca_file = \"/c.pem\"".into(), "ca_file_without_server_name"),
        (
            format!("ca_file = \"/c.pem\", spki_sha256 = [\"{PIN_A}\"]"),
            "ca_file_with_pins",
        ),
        // No switch to turn verification off, and no other unknown key.
        (
            "server_name = \"a.test\", verify = false".into(),
            "bad_profile_toml",
        ),
        ("spki_sha256 = \"x\"".into(), "bad_profile_toml"),
        // Names.
        ("server_name = \"\"".into(), "bad_server_name"),
        ("server_name = \"127.0.0.1\"".into(), "bad_server_name"),
        ("server_name = \"::1\"".into(), "bad_server_name"),
        ("server_name = \"[::1]\"".into(), "bad_server_name"),
        ("server_name = \"Example.test\"".into(), "bad_server_name"),
        ("server_name = \"a..test\"".into(), "bad_server_name"),
        ("server_name = \".a.test\"".into(), "bad_server_name"),
        ("server_name = \"a.test.\"".into(), "bad_server_name"),
        ("server_name = \"-a.test\"".into(), "bad_server_name"),
        ("server_name = \"a-.test\"".into(), "bad_server_name"),
        ("server_name = \"a_b.test\"".into(), "bad_server_name"),
        ("server_name = \"*.a.test\"".into(), "bad_server_name"),
        ("server_name = \"a.test:443\"".into(), "bad_server_name"),
        (
            format!("server_name = \"{}.test\"", "a".repeat(64)),
            "bad_server_name",
        ),
        // CA file paths.
        (
            "server_name = \"a.test\", ca_file = \"c.pem\"".into(),
            "bad_ca_file_path",
        ),
        (
            "server_name = \"a.test\", ca_file = \"/etc/../c.pem\"".into(),
            "bad_ca_file_path",
        ),
        (
            "server_name = \"a.test\", ca_file = \"/etc/./c.pem\"".into(),
            "bad_ca_file_path",
        ),
        (
            "server_name = \"a.test\", ca_file = \"/etc/\"".into(),
            "bad_ca_file_path",
        ),
        (
            "server_name = \"a.test\", ca_file = \"/a\\u0000b\"".into(),
            "bad_ca_file_path",
        ),
        (
            format!(
                "server_name = \"a.test\", ca_file = \"/{}\"",
                "a".repeat(MAX_CA_PATH)
            ),
            "bad_ca_file_path",
        ),
        (
            "server_name = \"a.test\", ca_file = \"/etc/pezate/healthcheck.d//c.pem\"".into(),
            "bad_ca_file_path",
        ),
        // Only below the profile directory, whose tree is root's.
        (
            "server_name = \"a.test\", ca_file = \"/c.pem\"".into(),
            "ca_file_outside_profile_dir",
        ),
        (
            "server_name = \"a.test\", ca_file = \"/etc/ssl/certs/ca.pem\"".into(),
            "ca_file_outside_profile_dir",
        ),
        (
            "server_name = \"a.test\", ca_file = \"/etc/pezate/ca.pem\"".into(),
            "ca_file_outside_profile_dir",
        ),
        (
            "server_name = \"a.test\", ca_file = \"/etc/pezate/healthcheck.dx/c.pem\"".into(),
            "ca_file_outside_profile_dir",
        ),
        (
            "server_name = \"a.test\", ca_file = \"/etc/pezate/healthcheck.d\"".into(),
            "ca_file_outside_profile_dir",
        ),
        // Pins.
        ("spki_sha256 = []".into(), "bad_pin_count"),
        (five, "bad_pin_count"),
        (
            format!("spki_sha256 = [\"{PIN_A}\", \"{PIN_A}\"]"),
            "duplicate_spki_sha256",
        ),
        (
            format!("spki_sha256 = [\"{}\"]", PIN_A.to_uppercase()),
            "bad_spki_sha256",
        ),
        (
            format!("spki_sha256 = [\"{}\"]", &PIN_A[..63]),
            "bad_spki_sha256",
        ),
        (format!("spki_sha256 = [\"{PIN_A}0\"]"), "bad_spki_sha256"),
        (
            format!("spki_sha256 = [\"{}g\"]", &PIN_A[..63]),
            "bad_spki_sha256",
        ),
        (
            format!("spki_sha256 = [\"sha256:{}\"]", &PIN_A[..57]),
            "bad_spki_sha256",
        ),
    ];
    for (tls, code) in cases {
        assert_eq!(
            parse(tls_profile(&tls).as_bytes()).unwrap_err(),
            code,
            "{tls}"
        );
    }
    let long = format!("{}.test", vec!["a".repeat(63); 4].join("."));
    assert!(long.len() > MAX_SERVER_NAME);
    assert!(!is_server_name(&long));
    let at = format!("{}.{}", vec!["a".repeat(63); 3].join("."), "b".repeat(61));
    assert_eq!(at.len(), MAX_SERVER_NAME);
    assert!(is_server_name(&at));
    assert!(is_server_name("localhost"));
    assert!(is_server_name("1a.example"));
    assert!(is_server_name("example.c0m"));
}

#[test]
fn ca_file_rules() {
    // `d` stands for PROFILE_DIR, as the launcher's profile directory does.
    let d = tmp("ca");
    let ca = d.join("ca");
    std::fs::create_dir(&ca).unwrap();
    std::fs::set_permissions(&ca, std::fs::Permissions::from_mode(0o755)).unwrap();
    let p = ca.join("ca.pem");
    let name = "/etc/pezate/healthcheck.d/ca/ca.pem";
    let mode = |path: &Path, m: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(m)).unwrap()
    };
    std::fs::write(&p, "pem").unwrap();
    mode(&p, 0o644);
    assert_eq!(read_ca_file(&d, name, me()).unwrap(), b"pem");
    // Directly in the profile directory too.
    std::fs::write(d.join("top.pem"), "top").unwrap();
    mode(&d.join("top.pem"), 0o644);
    assert_eq!(
        read_ca_file(&d, "/etc/pezate/healthcheck.d/top.pem", me()).unwrap(),
        b"top"
    );
    // Only below PROFILE_DIR.
    for outside in [
        "/etc/pezate/ca.pem",
        "/etc/ssl/certs/ca.pem",
        "/etc/pezate/healthcheck.dx/ca.pem",
        "/etc/pezate/healthcheck.d",
        "/etc/pezate/healthcheck.d/",
    ] {
        assert_eq!(
            read_ca_file(&d, outside, me()).unwrap_err(),
            "ca_file_outside_profile_dir",
            "{outside}"
        );
    }
    assert_eq!(
        read_ca_file(&d, name, me().wrapping_add(1)).unwrap_err(),
        "ca_file_dir_writable_by_others"
    );
    for m in [0o664, 0o646] {
        mode(&p, m);
        assert_eq!(
            read_ca_file(&d, name, me()).unwrap_err(),
            "ca_file_writable_by_others"
        );
    }
    // The launcher reads it as a throw-away user: others must read it.
    for m in [0o600, 0o640, 0o400, 0o440] {
        mode(&p, m);
        assert_eq!(
            read_ca_file(&d, name, me()).unwrap_err(),
            "ca_file_not_world_readable",
            "{m:o}"
        );
    }
    for m in [0o644, 0o444] {
        mode(&p, m);
        assert_eq!(read_ca_file(&d, name, me()).unwrap(), b"pem", "{m:o}");
    }
    mode(&p, 0o644);
    std::os::unix::fs::symlink(&p, ca.join("link.pem")).unwrap();
    assert_eq!(
        read_ca_file(&d, "/etc/pezate/healthcheck.d/ca/link.pem", me()).unwrap_err(),
        "ca_file_not_regular"
    );
    assert_eq!(
        read_ca_file(&d, "/etc/pezate/healthcheck.d/ca/none.pem", me()).unwrap_err(),
        "ca_file_missing"
    );
    assert_eq!(
        read_ca_file(&d, "/etc/pezate/healthcheck.d/none/ca.pem", me()).unwrap_err(),
        "ca_file_missing"
    );
    // Every directory on the way is checked: one others can write, and
    // one that is a symlink, are refused.
    mode(&ca, 0o775);
    assert_eq!(
        read_ca_file(&d, name, me()).unwrap_err(),
        "ca_file_dir_writable_by_others"
    );
    mode(&ca, 0o755);
    std::os::unix::fs::symlink(&ca, d.join("calink")).unwrap();
    assert_eq!(
        read_ca_file(&d, "/etc/pezate/healthcheck.d/calink/ca.pem", me()).unwrap_err(),
        "ca_file_dir_unreadable"
    );
    std::fs::write(&p, vec![b'#'; MAX_CA_FILE_BYTES + 1]).unwrap();
    assert_eq!(
        read_ca_file(&d, name, me()).unwrap_err(),
        "ca_file_too_large"
    );
    mode(&d, 0o775);
    assert_eq!(
        read_ca_file(&d, name, me()).unwrap_err(),
        "ca_file_dir_writable_by_others"
    );
    let _ = std::fs::remove_dir_all(&d);
}

/// The launcher, the executor and `pezate-config-apply` link this
/// library; nothing that opens a socket or speaks TLS may enter it.
#[test]
fn dependencies_stay_small() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let manifest: toml::Table = toml::from_str(&text).unwrap();
    let deps: Vec<&String> = manifest["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(deps, ["rustix", "serde", "toml"]);
    for section in ["build-dependencies", "target"] {
        assert!(!manifest.contains_key(section), "{section}");
    }
}

/// The TOML examples in the crate documentation are valid TOML 1.0 and
/// valid profiles.
#[test]
fn doc_examples_parse() {
    let mut examples = Vec::new();
    let mut cur: Option<String> = None;
    for line in include_str!("lib.rs").lines() {
        let Some(doc) = line.strip_prefix("//!") else {
            continue;
        };
        let doc = doc.strip_prefix(' ').unwrap_or(doc);
        match (doc, cur.as_mut()) {
            ("```toml", None) => cur = Some(String::new()),
            ("```", Some(_)) => examples.push(cur.take().unwrap()),
            (l, Some(text)) => {
                text.push_str(l);
                text.push('\n');
            }
            _ => {}
        }
    }
    assert_eq!(examples.len(), 3, "{examples:?}");
    for e in &examples {
        toml::from_str::<toml::Table>(e).unwrap_or_else(|err| panic!("{e}: {err}"));
        parse(e.as_bytes()).unwrap_or_else(|code| panic!("{e}: {code}"));
    }
    // The HTTPS example uses a name with ca_file.
    assert!(matches!(
        parse(examples[2].as_bytes()),
        Ok(Check::Http(HttpCheck {
            tls: Some(Tls::Name {
                ca_file: Some(_),
                ..
            }),
            ..
        }))
    ));
}

/// The boundaries of RFC 7468 section 5, checked without decoding.
#[test]
fn ca_pem_boundaries() {
    let ok: &[&[u8]] = &[
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        b"-----BEGIN CERTIFICATE-----\r\nAAAA\r\n-----END CERTIFICATE-----\r\n",
        b"-----BEGIN CERTIFICATE-----\rAAAA\r-----END CERTIFICATE-----\r",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\n \t\n",
        // A bundle of two.
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n\
          -----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n",
    ];
    for pem in ok {
        assert_eq!(
            check_ca_pem(pem),
            Ok(()),
            "{:?}",
            String::from_utf8_lossy(pem)
        );
    }
    let bad: &[&[u8]] = &[
        b"",
        b"\n",
        b"pem",
        b"not pem",
        b"-----BEGIN CERTIFICATE-----\n",
        b"-----BEGIN CERTIFICATE-----",
        b"-----END CERTIFICATE-----\n",
        b"-----BEGIN CERTIFICATE----------END CERTIFICATE-----",
        b"-----BEGIN CERTIFICATE-----\nAAAA-----END CERTIFICATE-----\n",
        b"-----BEGIN CERTIFICATE-----AAAA\n-----END CERTIFICATE-----\n",
        // Leading text or white space, another label, DER.
        b"# CA\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        b" -----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END X509 CRL-----\n",
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\ntrailer\n",
        b"\x30\x82\x01\x00",
    ];
    for pem in bad {
        assert_eq!(
            check_ca_pem(pem),
            Err("ca_file_not_pem"),
            "{:?}",
            String::from_utf8_lossy(pem)
        );
    }
}

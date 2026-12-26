// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `man/pezate-config-apply.8` against the code. The page is the reference
//! for the arguments; this test keeps it in step with the list the parser
//! uses ([`pezate_config_apply::OPTIONS`]) and with the exit codes
//! ([`pezate_config_apply::CODES`]).

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::ffi::OsString;

use pezate_config_apply::auto_policy::{AUTO_CODES, POLICY_DIR, POLICY_FILE, SIGNATURE_FILE};
use pezate_config_apply::from_setup::SETUP_CODES;
use pezate_config_apply::{parse_args, Paths, CODES, OPTIONS};

const FILE: &str = "pezate-config-apply.8";
const PAGE: &str = include_str!("../../../man/pezate-config-apply.8");

#[test]
fn page_is_plain_ascii() {
    assert_ascii(PAGE);
}

#[test]
fn th_matches_the_file_name_with_a_fixed_date() {
    assert_th(PAGE, FILE);
}

#[test]
fn page_has_the_required_sections() {
    assert_sections(
        PAGE,
        &[
            "NAME",
            "SYNOPSIS",
            "DESCRIPTION",
            "OPTIONS",
            "EXIT STATUS",
            "FILES",
            "SEE ALSO",
        ],
    );
}

#[test]
fn every_option_is_documented_and_every_documented_option_exists() {
    let code: BTreeSet<String> = OPTIONS.iter().map(|s| s.to_string()).collect();
    let page: BTreeSet<String> = tags(&section(PAGE, "OPTIONS")).into_iter().collect();
    assert_eq!(page, code, "OPTIONS section");
    let used = long_options(&body_without_notes(PAGE));
    assert_eq!(used, code, "options named anywhere in the page");
    // The parser accepts each of them on its own, and nothing else.
    for opt in &code {
        assert!(parse_args(&[OsString::from(opt)]).is_ok(), "{opt}");
    }
    assert!(parse_args(&[OsString::from("--force")]).is_err());
}

#[test]
fn every_exit_code_is_documented_under_its_status() {
    let exit = section(PAGE, "EXIT STATUS");
    // The text of each `.TP` entry, by its tag.
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i < exit.len() {
        if exit[i] == ".TP" && i + 1 < exit.len() {
            let tag = plain(exit[i + 1].trim_start_matches(".B ").trim());
            let mut body = String::new();
            let mut j = i + 2;
            while j < exit.len() && exit[j] != ".TP" && !exit[j].starts_with(".PP") {
                body.push_str(&plain(exit[j]));
                body.push('\n');
                j += 1;
            }
            entries.push((tag, body));
            i = j;
        } else {
            i += 1;
        }
    }
    let body_of = |n: u8| {
        entries
            .iter()
            .find(|(t, _)| *t == n.to_string())
            .map(|(_, b)| b.clone())
            .unwrap_or_else(|| panic!("no entry for status {n}"))
    };
    // Every code with its status: the hand-written path, the guided
    // setup path and --auto-policy share one EXIT STATUS list.
    let all: BTreeSet<(&str, u8)> = CODES
        .iter()
        .chain(SETUP_CODES.iter())
        .chain(AUTO_CODES.iter())
        .copied()
        .collect();
    // The codes named in an entry, as whole words.
    let named = |b: &str| -> BTreeSet<String> {
        b.split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'))
            .filter(|w| all.iter().any(|(c, _)| c == w))
            .map(str::to_string)
            .collect()
    };
    let mut statuses: BTreeSet<u8> = all.iter().map(|(_, n)| *n).collect();
    statuses.insert(0);
    statuses.insert(1);
    for n in &statuses {
        let codes: BTreeSet<String> = all
            .iter()
            .filter(|(_, m)| m == n)
            .map(|(c, _)| c.to_string())
            .collect();
        assert_eq!(named(&body_of(*n)), codes, "status {n}");
    }
    assert_eq!(
        entries
            .iter()
            .map(|(t, _)| t.clone())
            .collect::<BTreeSet<_>>(),
        statuses.iter().map(u8::to_string).collect::<BTreeSet<_>>()
    );
}

#[test]
fn files_name_the_paths_of_the_code() {
    let files = plain(&section(PAGE, "FILES").join("\n"));
    let p = Paths::production();
    for (dir, name) in [
        (&p.config_dir, &p.config_name),
        (&p.config_dir, &p.applied_name),
        (&p.template_dir, &p.template_name),
        (&p.rules_dir, &p.rules_name),
        (&p.needrestart_dir, &p.needrestart_name),
    ] {
        let path = format!("{dir}/{name}");
        assert!(files.contains(&path), "{path}");
    }
    for name in [POLICY_FILE, SIGNATURE_FILE] {
        let path = format!("{}/{POLICY_DIR}/{name}", p.config_dir);
        assert!(files.contains(&path), "{path}");
    }
    for path in [
        &p.healthcheck_dir,
        &p.group_file,
        &p.passwd_file,
        &p.login_defs_file,
        &"/etc/pezate/signers.d/".to_string(),
        &"/etc/pezate/notify.d/".to_string(),
    ] {
        assert!(files.contains(path.as_str()), "{path}");
    }
}

/// The line `--from-setup` prints for each temporary file a killed run
/// left behind is shown in the page as the code prints it, followed by
/// the path.
#[test]
fn the_leftover_temporary_file_line_is_the_code() {
    let line = format!(
        "\n{}path\n",
        pezate_config_apply::from_setup::LEFTOVER_TEMP_LINE
    );
    assert!(plain(PAGE).contains(&line), "{line}");
}

/// The setup prints nothing on automatic approval, and the page does not
/// tell how to lower the level for it.
#[test]
fn the_page_has_no_setup_line_on_automatic_approval() {
    let page = plain(PAGE);
    assert!(!page.contains("\nAutomatic approval: to use it on this Protect-0 host"));
    assert!(page.contains("the setup asks nothing about it and prints nothing about it"));
    assert!(!page.contains("to use it, write protection_level"));
    assert!(!page.contains("\"PL0\" in [host] of /etc/pezate/pezate.toml by hand"));
}

/// The profile examples of `HTTPS HEALTH CHECKS` (the `.EX` blocks that
/// start with `net = true`) parse with the launcher's rules and use TLS.
#[test]
fn https_examples_parse() {
    let sec = section(PAGE, "HTTPS HEALTH CHECKS");
    let mut examples = Vec::new();
    let mut cur: Option<String> = None;
    for line in &sec {
        match (*line, cur.as_mut()) {
            (".EX", _) => cur = Some(String::new()),
            (".EE", Some(_)) => examples.push(cur.take().unwrap()),
            (l, Some(text)) => {
                text.push_str(&plain(l));
                text.push('\n');
            }
            _ => {}
        }
    }
    let profiles: Vec<&String> = examples
        .iter()
        .filter(|e| e.starts_with("net = true"))
        .collect();
    assert_eq!(profiles.len(), 2, "{examples:?}");
    for p in profiles {
        match pezate_healthcheck::parse(p.as_bytes()) {
            Ok(pezate_healthcheck::Check::Http(h)) => assert!(h.tls.is_some(), "{p}"),
            other => panic!("{p}: {other:?}"),
        }
    }
}

/// Each `tls` refusal the page lists is the parser's code for such a
/// table, and the limits it states are the code's.
#[test]
fn https_profile_codes_and_limits_are_the_code() {
    let sec = plain(&section(PAGE, "HTTPS HEALTH CHECKS").join("\n"));
    let pin = |c: char| format!("\"{}\"", c.to_string().repeat(64));
    let cases = [
        ("tls_without_verification", "{ }".to_string()),
        (
            "tls_name_and_pins",
            format!(
                "{{ server_name = \"a.example\", spki_sha256 = [{}] }}",
                pin('a')
            ),
        ),
        (
            "ca_file_with_pins",
            format!(
                "{{ ca_file = \"/etc/pezate/healthcheck.d/ca.pem\", spki_sha256 = [{}] }}",
                pin('a')
            ),
        ),
        (
            "ca_file_without_server_name",
            "{ ca_file = \"/etc/pezate/healthcheck.d/ca.pem\" }".to_string(),
        ),
        (
            "bad_server_name",
            "{ server_name = \"127.0.0.1\" }".to_string(),
        ),
        (
            "bad_ca_file_path",
            "{ server_name = \"a.example\", ca_file = \"/etc/pezate/healthcheck.d/../ca.pem\" }"
                .to_string(),
        ),
        (
            "ca_file_outside_profile_dir",
            "{ server_name = \"a.example\", ca_file = \"/etc/ssl/ca.pem\" }".to_string(),
        ),
        ("bad_pin_count", "{ spki_sha256 = [] }".to_string()),
        (
            "bad_spki_sha256",
            format!("{{ spki_sha256 = [{}] }}", pin('A')),
        ),
        (
            "duplicate_spki_sha256",
            format!("{{ spki_sha256 = [{}, {}] }}", pin('a'), pin('a')),
        ),
        ("bad_profile_toml", "{ verify = false }".to_string()),
    ];
    for (code, tls) in cases {
        let p = format!(
            "net = true\nhttp = {{ port = 8443, path = \"/health\", expect_status = 200, tls = {tls} }}\n"
        );
        assert_eq!(pezate_healthcheck::parse(p.as_bytes()), Err(code), "{p}");
        assert!(sec.contains(code), "{code} not in the page");
    }
    assert!(sec.contains(&format!("{}/", pezate_healthcheck::PROFILE_DIR)));
    assert!(sec.contains(&format!(
        "deadline of {} seconds",
        pezate_healthcheck::HTTP_TIMEOUT.as_secs()
    )));
    assert!(sec.contains(&format!(
        "1 to {} distinct pins",
        pezate_healthcheck::MAX_PINS
    )));
    assert!(sec.contains(&format!(
        "at most {} bytes",
        pezate_healthcheck::MAX_SERVER_NAME
    )));
    assert!(sec.contains(&format!(
        "at most {} KiB",
        pezate_healthcheck::MAX_CA_FILE_BYTES / 1024
    )));
}

// --- page helpers (the same in both crates' tests/man.rs) ---

/// Every byte printable ASCII or a newline: no tab, no other control
/// character, nothing outside ASCII (so no invisible character either).
fn assert_ascii(page: &str) {
    for (n, line) in page.split('\n').enumerate() {
        for b in line.bytes() {
            assert!((0x20..0x7f).contains(&b), "line {}: byte {b:#04x}", n + 1);
        }
    }
    assert!(page.ends_with('\n'));
}

/// The arguments of a request line, with roff's double quotes.
fn roff_args(rest: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let (mut quoted, mut started) = (false, false);
    for c in rest.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            ' ' if !quoted => {
                if started {
                    out.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            _ => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(cur);
    }
    out
}

/// `.TH`: the name and section match the file name, and the date is a
/// literal `YYYY-MM-DD`, not a string or register filled at build time.
fn assert_th(page: &str, file: &str) {
    let th: Vec<&str> = page.lines().filter(|l| l.starts_with(".TH ")).collect();
    assert_eq!(th.len(), 1, "one .TH");
    let args = roff_args(&th[0][4..]);
    let (stem, section) = file.rsplit_once('.').unwrap();
    assert!(args[0].eq_ignore_ascii_case(stem), "{args:?}");
    assert_eq!(args[1], section);
    let date = args[2].as_bytes();
    assert_eq!(date.len(), 10, "{}", args[2]);
    for (i, b) in date.iter().enumerate() {
        if i == 4 || i == 7 {
            assert_eq!(*b, b'-', "{}", args[2]);
        } else {
            assert!(b.is_ascii_digit(), "{}", args[2]);
        }
    }
}

/// roff's escapes taken out: `\-` is `-`, font changes are dropped.
fn plain(s: &str) -> String {
    s.replace("\\-", "-")
        .replace("\\fB", "")
        .replace("\\fI", "")
        .replace("\\fR", "")
        .replace("\\fP", "")
}

/// The lines of the section `.SH name`.
fn section<'a>(page: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in page.lines() {
        if let Some(h) = line.strip_prefix(".SH ") {
            inside = roff_args(h).join(" ") == name;
        } else if inside {
            out.push(line);
        }
    }
    assert!(!out.is_empty(), "no section {name}");
    out
}

/// The first word of each `.TP` tag in `lines`.
fn tags(lines: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for w in lines.windows(2) {
        if w[0] == ".TP" {
            let tag = w[1];
            let rest = match tag.split_once(' ') {
                Some((m, r)) if m.starts_with('.') => r,
                _ => tag,
            };
            let first = roff_args(rest).into_iter().next().unwrap_or_default();
            let word = plain(&first);
            out.push(word.split_whitespace().next().unwrap_or("").to_string());
        }
    }
    out
}

/// Every `--option` in `lines`, after the escapes are taken out.
fn long_options(lines: &[&str]) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for line in lines.iter().filter(|l| !l.starts_with(".\\\"")) {
        let text = plain(line);
        let b = text.as_bytes();
        let mut i = 0;
        while let Some(at) = text[i..].find("--") {
            let start = i + at;
            let mut end = start + 2;
            while end < b.len() && (b[end].is_ascii_lowercase() || b[end] == b'-') {
                end += 1;
            }
            let before_ok = start == 0 || !b[start - 1].is_ascii_alphanumeric();
            if before_ok && end > start + 2 {
                out.insert(text[start..end].trim_end_matches('-').to_string());
            }
            i = end.max(start + 2);
        }
    }
    out
}

/// The sections every page has.
fn assert_sections(page: &str, wanted: &[&str]) {
    for s in wanted {
        let _ = section(page, s);
    }
}

/// Everything but the comment lines and the NOTES section (which may
/// name what is not implemented yet).
fn body_without_notes(page: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut notes = false;
    for line in page.lines() {
        if let Some(h) = line.strip_prefix(".SH ") {
            notes = h == "NOTES";
        }
        if !notes && !line.starts_with(".\\\"") {
            out.push(line);
        }
    }
    out
}

/// The guided setup's section names the first line of the file it
/// writes, and the detail given when the rendering differs.
#[test]
fn the_rendered_file_is_described() {
    let setup = section(PAGE, "GUIDED SETUP");
    assert!(
        setup.contains(&pezate_setup_proposal::SETUP_HEADER),
        "the header line"
    );
    let detail = pezate_config_apply::from_setup::RENDER_DIFFERS;
    assert!(setup.contains(&format!(".B {detail}").as_str()), "{detail}");
    let exit = section(PAGE, "EXIT STATUS");
    assert!(
        exit.contains(&format!(".BR {detail} ,").as_str()),
        "{detail}"
    );
}

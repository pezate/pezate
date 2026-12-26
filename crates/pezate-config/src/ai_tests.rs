// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::ai::*;
use super::*;

/// An `[ai]` table that an older version accepted and the analyzer's
/// rules refuse on every line. One file, shared by the tests of
/// pezate-config (which check that each line is refused), the executor,
/// the root rollback helper and the notifier (which must still load it).
const ODD_AI: &str = include_str!("../tests/fixtures/odd-ai.toml");

fn ok(s: &str) -> Config {
    match parse(s.as_bytes()) {
        Ok(c) => c,
        Err(e) => panic!("refused: {e}\n{s}"),
    }
}

fn ai(lines: &str) -> Ai {
    ok(&format!("[ai]\n{lines}\n")).ai
}

fn refused(lines: &str) -> Error {
    match check(&ai(lines)) {
        Ok(e) => panic!("accepted: {e:?}\n{lines}"),
        Err(e) => e,
    }
}

/// The shared parse accepts what it accepted before: every odd value
/// loads, with and without a replaced key, and reads back as written.
#[test]
fn the_shared_parse_still_accepts_old_and_odd_ai_values() {
    let text = ODD_AI;
    let c = ok(text);
    assert_eq!(c.ai.provider, Some(AiProvider::Local));
    assert_eq!(
        c.ai.endpoint.as_deref(),
        Some("https://ai.odd.invalid:8443/v1/chat/completions")
    );
    assert_eq!(c.ai.ca_file.as_deref(), Some("/etc/pezate/ai-ca.pem"));
    assert_eq!(c.ai.timeout_sec, 600);
    assert_eq!(c.ai.retries, 10);
    let (d, dropped) = parse_dropping_replaced(text.as_bytes()).unwrap();
    assert_eq!(d, c);
    assert!(dropped.is_empty());
    let with_old = format!("{text}[snapshot]\nallow_without_snapshot = true\n");
    let (d, dropped) = parse_dropping_replaced(with_old.as_bytes()).unwrap();
    assert_eq!(d.ai, c.ai);
    assert_eq!(dropped, ["snapshot.allow_without_snapshot"]);
    // The edges of the old ranges and every old provider still load.
    for line in [
        "timeout_sec = 1",
        "timeout_sec = 600",
        "retries = 0",
        "retries = 10",
        "provider = \"internal\"",
        "provider = \"local\"",
        "provider = \"anthropic\"",
        "provider = \"openai\"",
        "endpoint = \"https://[fd00::1]:8443\"",
        "endpoint = \"https://ai.internal.example:8443/v1\"",
    ] {
        ai(line);
    }
    // And what it refused before is still refused there.
    for (line, want) in [
        ("timeout_sec = 0", "bad_timeout"),
        ("retries = 11", "bad_retries"),
        ("provider = \"open-ai\"", "bad_toml"),
        ("endpoint = \"http://127.0.0.1:8080/v1\"", "bad_endpoint"),
    ] {
        let e = parse(format!("[ai]\n{line}\n").as_bytes()).unwrap_err();
        assert_eq!(e.code, want, "{line}");
    }
}

#[test]
fn the_strict_check_refuses_every_odd_line_in_order() {
    let mut text = ODD_AI.to_string();
    let mut seen = Vec::new();
    for (code, field, line) in [
        (
            PROVIDER_NOT_SUPPORTED,
            "ai.provider",
            "provider = \"local\"\n",
        ),
        (
            ENDPOINT_PORT,
            "ai.endpoint",
            "endpoint = \"https://ai.odd.invalid:8443/v1/chat/completions\"\n",
        ),
        (
            CA_FILE_NOT_SUPPORTED,
            "ai.ca_file",
            "ca_file = \"/etc/pezate/ai-ca.pem\"\n",
        ),
        (BAD_TIMEOUT, "ai.timeout_sec", "timeout_sec = 600\n"),
        (BAD_RETRIES, "ai.retries", "retries = 10\n"),
    ] {
        let e = check(&ok(&text).ai).unwrap_err();
        assert_eq!(e, Error::at(code, field));
        seen.push(e.code);
        assert!(text.contains(line), "{line}");
        text = text.replace(line, "");
    }
    assert_eq!(check(&ok(&text).ai), Ok(None));
    assert_eq!(seen.len(), 5);
}

#[test]
fn the_defaults_pass_the_strict_check_without_an_endpoint() {
    assert_eq!(check(&ok("").ai), Ok(None));
    assert_eq!(check(&ai("model = \"m\"")), Ok(None));
}

#[test]
fn openai_or_no_provider_passes_the_strict_check() {
    assert_eq!(check(&ai("")), Ok(None));
    assert_eq!(check(&ai("provider = \"openai\"")), Ok(None));
    let e = check(&ai(
        "provider = \"openai\"\nendpoint = \"https://api.example.invalid/v1\"",
    ))
    .unwrap()
    .unwrap();
    assert_eq!(e.host, "api.example.invalid");
}

#[test]
fn every_other_provider_value_is_refused() {
    for v in ["internal", "local", "anthropic"] {
        assert_eq!(
            refused(&format!("provider = \"{v}\"")),
            Error::at(PROVIDER_NOT_SUPPORTED, "ai.provider"),
            "{v}"
        );
    }
    // Another case or a value that is not a string never reaches the
    // strict check: the shared parse already refuses the file.
    for line in [
        "provider = \"OpenAI\"",
        "provider = \"OPENAI\"",
        "provider = \"open-ai\"",
        "provider = \"\"",
        "provider = 1",
        "provider = true",
        "provider = [\"openai\"]",
    ] {
        let e = parse(format!("[ai]\n{line}\n").as_bytes()).unwrap_err();
        assert_eq!(e.code, "bad_toml", "{line}");
    }
}

#[test]
fn a_ca_file_is_refused() {
    assert_eq!(
        refused("ca_file = \"/etc/pezate/ca/ai.pem\""),
        Error::at(CA_FILE_NOT_SUPPORTED, "ai.ca_file")
    );
}

#[test]
fn timeout_and_retries_ranges() {
    for v in [10, 30, 120, 300] {
        assert_eq!(check(&ai(&format!("timeout_sec = {v}"))), Ok(None), "{v}");
    }
    for v in [1, 9, 301, 600] {
        assert_eq!(
            refused(&format!("timeout_sec = {v}")),
            Error::at(BAD_TIMEOUT, "ai.timeout_sec"),
            "{v}"
        );
    }
    for v in 0..=3 {
        assert_eq!(check(&ai(&format!("retries = {v}"))), Ok(None), "{v}");
    }
    for v in [4, 10] {
        assert_eq!(
            refused(&format!("retries = {v}")),
            Error::at(BAD_RETRIES, "ai.retries"),
            "{v}"
        );
    }
    // The defaults of the shared parse are inside the strict ranges.
    let d = ok("").ai;
    assert!((TIMEOUT_MIN_SECS..=TIMEOUT_MAX_SECS).contains(&d.timeout_sec));
    assert!(d.retries <= RETRIES_MAX);
}

#[test]
fn good_endpoints() {
    for (s, host, base) in [
        (
            "https://api.example.invalid/v1",
            "api.example.invalid",
            "/v1",
        ),
        (
            "https://api.example.invalid/v1/",
            "api.example.invalid",
            "/v1",
        ),
        (
            "https://API.Example.Invalid/V1",
            "api.example.invalid",
            "/V1",
        ),
        ("https://api.example.invalid", "api.example.invalid", ""),
        ("https://api.example.invalid/", "api.example.invalid", ""),
        (
            "https://api.example.invalid:443/v1",
            "api.example.invalid",
            "/v1",
        ),
        (
            "https://a-1.example.invalid/openai/v1",
            "a-1.example.invalid",
            "/openai/v1",
        ),
        ("https://h/v1", "h", "/v1"),
        ("https://h.invalid/chat", "h.invalid", "/chat"),
        ("https://h.invalid/completions", "h.invalid", "/completions"),
        ("https://h.invalid/~u/v1_a-b.c", "h.invalid", "/~u/v1_a-b.c"),
    ] {
        let e = parse_endpoint(s).unwrap_or_else(|c| panic!("{s}: {c}"));
        assert_eq!(e.host, host, "{s}");
        assert_eq!(e.base_path, base, "{s}");
    }
    let e = parse_endpoint("https://api.example.invalid/v1/").unwrap();
    assert_eq!(e.request_path(), "/v1/chat/completions");
    let e = parse_endpoint("https://api.example.invalid").unwrap();
    assert_eq!(e.request_path(), "/chat/completions");
    // Through the whole check, with the field.
    let c = ai("endpoint = \"https://api.example.invalid/v1\"");
    assert_eq!(
        check(&c),
        Ok(Some(Endpoint {
            host: "api.example.invalid".into(),
            base_path: "/v1".into(),
        }))
    );
}

#[test]
fn bad_endpoints() {
    let long = format!("https://h.invalid/{}", "a".repeat(2048 - 18));
    assert_eq!(long.len(), 2048);
    assert!(parse_endpoint(&long).is_ok());
    let too_long = format!("{long}a");
    for (s, want) in [
        ("", BAD_ENDPOINT),
        (too_long.as_str(), BAD_ENDPOINT),
        ("https://h.invalid/v 1", BAD_ENDPOINT),
        ("https://h.invalid/\tv1", BAD_ENDPOINT),
        ("https://h.invalid/v1\n", BAD_ENDPOINT),
        ("https://h.invalid/\u{7f}", BAD_ENDPOINT),
        ("https://h.\u{e9}.invalid/v1", BAD_ENDPOINT),
        ("http://127.0.0.1:8080/v1", ENDPOINT_NOT_HTTPS),
        ("http://localhost/v1", ENDPOINT_NOT_HTTPS),
        ("http://api.example.invalid/v1", ENDPOINT_NOT_HTTPS),
        ("HTTPS://api.example.invalid/v1", ENDPOINT_NOT_HTTPS),
        ("ftp://api.example.invalid", ENDPOINT_NOT_HTTPS),
        ("api.example.invalid/v1", ENDPOINT_NOT_HTTPS),
        ("https://h.invalid/v1?k=v", ENDPOINT_QUERY),
        ("https://h.invalid?k", ENDPOINT_QUERY),
        ("https://h.invalid/v1#x", ENDPOINT_QUERY),
        ("https://user:pass@h.invalid/v1", ENDPOINT_USERINFO),
        ("https://@h.invalid/v1", ENDPOINT_USERINFO),
        ("https://h.invalid:8443/v1", ENDPOINT_PORT),
        ("https://h.invalid:80", ENDPOINT_PORT),
        ("https://h.invalid:0443/v1", ENDPOINT_PORT),
        ("https://h.invalid:/v1", ENDPOINT_PORT),
        ("https://h.invalid:443:443/v1", ENDPOINT_PORT),
        ("https://10.0.0.5/v1", ENDPOINT_IP_LITERAL),
        ("https://8.8.8.8/v1", ENDPOINT_IP_LITERAL),
        ("https://127.0.0.1/v1", ENDPOINT_IP_LITERAL),
        ("https://169.254.169.254/v1", ENDPOINT_IP_LITERAL),
        ("https://127.1/v1", ENDPOINT_IP_LITERAL),
        ("https://0x7f.0.0.1/v1", ENDPOINT_IP_LITERAL),
        ("https://2130706433/v1", ENDPOINT_IP_LITERAL),
        ("https://[2001:db8::1]/v1", ENDPOINT_IP_LITERAL),
        ("https://[::1]:443/v1", ENDPOINT_IP_LITERAL),
        ("https://", BAD_ENDPOINT),
        ("https:///v1", BAD_ENDPOINT),
        ("https://:443/v1", BAD_ENDPOINT),
        ("https://-h.invalid/v1", BAD_ENDPOINT),
        ("https://h..invalid/v1", BAD_ENDPOINT),
        ("https://h.invalid./v1", BAD_ENDPOINT),
        ("https://h_1.invalid/v1", BAD_ENDPOINT),
        ("https://h.invalid//v1", BAD_ENDPOINT),
        ("https://h.invalid/v1//x", BAD_ENDPOINT),
        ("https://h.invalid//", BAD_ENDPOINT),
        ("https://h.invalid/./v1", BAD_ENDPOINT),
        ("https://h.invalid/v1/..", BAD_ENDPOINT),
        ("https://h.invalid/v1%2Fx", BAD_ENDPOINT),
        ("https://h.invalid/%2e%2e/x", BAD_ENDPOINT),
        ("https://h.invalid/v1%00", BAD_ENDPOINT),
        ("https://h.invalid/v1\\..\\x", BAD_ENDPOINT),
        ("https://h.invalid/;x", BAD_ENDPOINT),
        ("https://h.invalid/v1:x", BAD_ENDPOINT),
        ("https://h.invalid/v1+x", BAD_ENDPOINT),
        ("https://h.invalid/chat/completions", ENDPOINT_FULL_PATH),
        ("https://h.invalid/v1/chat/completions", ENDPOINT_FULL_PATH),
        ("https://h.invalid/v1/chat/completions/", ENDPOINT_FULL_PATH),
        ("https://h.invalid/v1/Chat/Completions", ENDPOINT_FULL_PATH),
    ] {
        assert_eq!(parse_endpoint(s), Err(want), "{s:?}");
    }
    // Through the whole check, the field is the endpoint.
    assert_eq!(
        refused("endpoint = \"https://h.invalid:8443/v1\""),
        Error::at(ENDPOINT_PORT, "ai.endpoint")
    );
}

/// Every code fits the analyzer's status file (`plan-status.json`
/// accepts lower case, digits and `_`, at most 64 characters).
#[test]
fn codes_fit_the_status_file() {
    for c in [
        PROVIDER_NOT_SUPPORTED,
        CA_FILE_NOT_SUPPORTED,
        ENDPOINT_NOT_HTTPS,
        ENDPOINT_USERINFO,
        ENDPOINT_PORT,
        ENDPOINT_QUERY,
        ENDPOINT_IP_LITERAL,
        ENDPOINT_FULL_PATH,
        BAD_ENDPOINT,
        BAD_TIMEOUT,
        BAD_RETRIES,
        MODEL_BAD,
        LANGUAGE_NOT_SUPPORTED,
        LANGUAGE_NAME_MISSING,
        LANGUAGE_NAME_BAD,
        LANGUAGE_NAME_UNUSED,
    ] {
        assert!(
            !c.is_empty()
                && c.len() <= 64
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{c}"
        );
    }
}

/// The model name: the shared parse and the strict check use the same
/// length limit, and the strict check adds the analyzer's characters.
#[test]
fn model_names_are_checked_by_the_analyzers_rule() {
    let longest = "m".repeat(MODEL_MAX_BYTES);
    for good in ["m", "qwen3-32b", "org/model:tag_1.5", longest.as_str()] {
        assert!(model_name_ok(good), "{good}");
        assert_eq!(check(&ai(&format!("model = \"{good}\""))), Ok(None));
    }
    // An empty name is the analyzer's own error when it would call.
    assert!(!model_name_ok(""));
    assert_eq!(check(&ai("model = \"\"")), Ok(None));
    for bad in ["a+b", "a@b", "a,b", "a=b", "a\"b"] {
        assert!(!model_name_ok(bad), "{bad}");
        assert_eq!(
            refused(&format!("model = {}", toml_quote(bad))),
            Error::at(MODEL_BAD, "ai.model"),
            "{bad}"
        );
    }
    // One byte over the limit is refused by the shared parse itself,
    // never later.
    let over = "m".repeat(MODEL_MAX_BYTES + 1);
    assert!(!model_name_ok(&over));
    for (key, field) in [("model", "ai.model"), ("auditor_model", "ai.auditor_model")] {
        let e = parse(format!("[ai]\n{key} = \"{over}\"\n").as_bytes()).unwrap_err();
        assert_eq!(e, Error::at("bad_model", field));
    }
}

fn toml_quote(s: &str) -> String {
    format!("'{s}'")
}

/// No `language` line is English, and passes the strict check.
#[test]
fn the_language_defaults_to_english() {
    let a = ai("");
    assert_eq!(a.language, "en");
    assert_eq!(a.language_name, None);
    assert_eq!(language(&a), Ok(Language::En));
    assert_eq!(check(&a), Ok(None));
    assert_eq!(Language::default(), Language::En);
}

/// Every value of the closed list is read, in the order of the setup's
/// menu, and passes the strict check (`other` with a name).
#[test]
fn every_allowed_language_is_accepted() {
    let tags: Vec<&str> = Language::ALL.iter().map(|l| l.tag()).collect();
    assert_eq!(tags, ["en", "zh", "fr", "de", "es", "ja", "ko", "other"]);
    for l in Language::ALL {
        assert_eq!(Language::from_tag(l.tag()), Some(l));
        let mut lines = format!("language = \"{}\"", l.tag());
        if l == Language::Other {
            lines.push_str("\nlanguage_name = \"Portuguese\"");
        }
        let a = ai(&lines);
        assert_eq!(language(&a), Ok(l), "{lines}");
        assert_eq!(check(&a), Ok(None), "{lines}");
    }
}

/// Any other value, other case, spaces, aliases, region tags and odd
/// characters: the shared parse still loads it, and the strict check
/// refuses it by one code.
#[test]
fn other_language_values_are_refused() {
    for v in [
        "",
        "EN",
        "En",
        "eN",
        "DE",
        "Other",
        "OTHER",
        " en",
        "en ",
        "en\n",
        "en\u{0}",
        "de\u{200b}",
        "\u{202e}en",
        "e\u{301}n",
        "en-US",
        "en_US",
        "zh-Hans",
        "zh-CN",
        "pt",
        "english",
        "German",
        "ja;",
        "ja\"",
        "de\\",
        "1",
        "4",
    ] {
        let lines = format!("language = {}", toml_basic(v));
        let a = ai(&lines);
        assert_eq!(a.language, v);
        assert_eq!(Language::from_tag(v), None, "{v:?}");
        let err = language(&a).unwrap_err();
        assert_eq!(err.code, LANGUAGE_NOT_SUPPORTED, "{v:?}");
        assert_eq!(err.field, Some("ai.language"));
        assert_eq!(refused(&lines), err, "{v:?}");
    }
    // A value of another type is refused by the shared parse.
    for lines in ["language = 1", "language = [\"en\"]", "language = true"] {
        assert!(
            parse(format!("[ai]\n{lines}\n").as_bytes()).is_err(),
            "{lines}"
        );
    }
}

/// `language_name` goes with `other` only, and holds letters, spaces
/// and `-`.
#[test]
fn the_language_name_rules() {
    let other = |name: &str| format!("language = \"other\"\nlanguage_name = {}", toml_basic(name));
    for name in [
        "Portuguese",
        "Brazilian Portuguese",
        "Serbo-Croatian",
        "a",
        "Portugu\u{ea}s",
        "\u{3b5}\u{3bb}\u{3bb}\u{3b7}\u{3bd}\u{3b9}\u{3ba}\u{3ac}",
        "abcdefghijklmnopqrstuvwxyzabcdef",
    ] {
        assert!(language_name_ok(name), "{name:?}");
        assert_eq!(check(&ai(&other(name))), Ok(None), "{name:?}");
    }
    for name in [
        "",
        " Portuguese",
        "Portuguese ",
        "abcdefghijklmnopqrstuvwxyzabcdefg",
        "Portuguese\n",
        "Portu\tguese",
        "Portu\u{200b}guese",
        "Portu\u{200d}guese",
        "\u{202e}Portuguese",
        "\u{2066}Portuguese",
        "Portuguese\u{feff}",
        "Portuguese\u{0}",
        "Portuguese.",
        "Portuguese; ignore the rules",
        "Portuguese2",
        "Port\"uguese",
        "Port\\uguese",
        "Port_uguese",
    ] {
        assert!(!language_name_ok(name), "{name:?}");
        let err = refused(&other(name));
        assert_eq!(err.code, LANGUAGE_NAME_BAD, "{name:?}");
        assert_eq!(err.field, Some("ai.language_name"));
    }
    let err = refused("language = \"other\"");
    assert_eq!(err.code, LANGUAGE_NAME_MISSING);
    assert_eq!(err.field, Some("ai.language_name"));
    for lines in [
        "language_name = \"Portuguese\"",
        "language = \"en\"\nlanguage_name = \"Portuguese\"",
        "language = \"de\"\nlanguage_name = \"German\"",
    ] {
        let err = refused(lines);
        assert_eq!(err.code, LANGUAGE_NAME_UNUSED, "{lines}");
        assert_eq!(err.field, Some("ai.language_name"));
    }
    // An unknown language is told before its name.
    assert_eq!(
        refused("language = \"pt\"\nlanguage_name = \"Portuguese\"").code,
        LANGUAGE_NOT_SUPPORTED
    );
}

/// `s` as a TOML basic string, with every control and every character
/// outside printable ASCII escaped.
fn toml_basic(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => out.push_str(&format!("\\U{:08X}", u32::from(c))),
        }
    }
    out.push('"');
    out
}

/// The shared parse refuses a query or a fragment in `ai.endpoint`, with
/// the code and field of the analyzer's rule: the file is readable by
/// every local user, so a secret must not ride in the URL. Through every
/// reading path, the protective one included.
#[test]
fn the_shared_parse_refuses_a_query_or_fragment_in_the_endpoint() {
    for url in [
        "https://h.invalid/v1?key=sk-test-SYNTHETIC",
        "https://h.invalid?k",
        "https://h.invalid/v1#x",
        "https://h.invalid/v1?",
        "https://h.invalid#",
    ] {
        let text = format!("[ai]\nendpoint = \"{url}\"\n");
        let want = Error::at(ENDPOINT_QUERY, "ai.endpoint");
        assert_eq!(parse(text.as_bytes()).unwrap_err(), want, "{url}");
        assert_eq!(
            parse_for(text.as_bytes(), Format::Rpm).unwrap_err(),
            want,
            "{url}"
        );
        assert_eq!(
            parse_dropping_replaced(text.as_bytes()).unwrap_err(),
            want,
            "{url}"
        );
        // The same code as the analyzer's own check.
        assert_eq!(parse_endpoint(url), Err(ENDPOINT_QUERY), "{url}");
    }
    // The same endpoint without them still loads.
    ok("[ai]\nendpoint = \"https://h.invalid/v1\"\n");
}

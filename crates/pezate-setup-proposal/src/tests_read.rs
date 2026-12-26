// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the strict reader. Synthetic answers only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::table::Field;
use crate::{codes, read, Change, Error, Op, Proposal, Value};
use crate::{MAX_BYTES, MAX_CHANGES, MAX_TEXT_CHARS, SCHEMA};

fn ask(questions: &str) -> String {
    format!(r#"{{"schema":"{SCHEMA}","kind":"ask","questions":{questions}}}"#)
}

fn propose(changes: &str) -> String {
    format!(
        r#"{{"schema":"{SCHEMA}","kind":"propose","changes":{changes},"summary":"Serve the web site."}}"#
    )
}

fn change(field: &str, op: &str, value: &str) -> String {
    format!(r#"{{"field":"{field}","op":"{op}","value":{value},"reason":"Found on the host."}}"#)
}

fn one(field: &str, op: &str, value: &str) -> String {
    propose(&format!("[{}]", change(field, op, value)))
}

fn code(text: &str) -> &'static str {
    read(text.as_bytes()).unwrap_err().code
}

const Q: &str = r#"[{"id":"q1","text":"Does this host serve web pages?","options":[{"id":"a","text":"Yes"},{"id":"b","text":"No"}]}]"#;

#[test]
fn reads_an_ask() {
    let p = read(ask(Q).as_bytes()).unwrap();
    let Proposal::Ask(qs) = p else { panic!() };
    assert_eq!(qs.len(), 1);
    assert_eq!(qs[0].id, "q1");
    assert_eq!(qs[0].options.len(), 2);
    assert_eq!(qs[0].options[1].text, "No");
}

#[test]
fn reads_a_propose_of_every_field() {
    let changes = [
        change("allow.packages", "add", r#""nginx""#),
        change("allow.packages", "remove", r#""old-pkg""#),
        change("allow.packages_all_security", "set", "true"),
        change("allow.units", "add", r#""nginx.service""#),
        change("allow.sshd_options", "add", r#""PermitRootLogin""#),
        change(
            "allow.sysctl_keys",
            "add",
            r#""kernel.unprivileged_bpf_disabled""#,
        ),
        change("allow.modules_block", "add", r#""dccp""#),
        change("level_b.enabled", "set", "false"),
        change("approval.second_signer", "set", r#""other""#),
        change("rollback.mode", "set", r#""manual""#),
        change("snapshot.config", "set", r#""root""#),
        change("snapshot.retain_days", "set", "5"),
        change("healthcheck.ignore_ports", "add", "8080"),
        change("healthcheck.ignore_units", "add", r#""cron.service""#),
        change("healthcheck.profiles", "add", r#""web""#),
        change("healthcheck.net_profiles", "add", r#""web""#),
        change("healthcheck.settle", "set", "0"),
        change("healthcheck.second_check_after", "set", "600"),
    ];
    let text = propose(&format!("[{}]", changes.join(",")));
    let Proposal::Propose(p) = read(text.as_bytes()).unwrap() else {
        panic!()
    };
    assert_eq!(p.changes.len(), changes.len());
    assert_eq!(p.summary, "Serve the web site.");
    assert_eq!(
        p.changes[0],
        Change {
            field: Field::AllowPackages,
            op: Op::Add,
            value: Value::Name("nginx".into()),
            reason: "Found on the host.".into(),
        }
    );
    assert_eq!(p.changes[2].value, Value::Bool(true));
    assert_eq!(p.changes[12].value, Value::Number(8080));
    // Every proposable field appears once at least.
    for f in crate::table::FIELDS {
        assert!(p.changes.iter().any(|c| c.field == *f), "{f:?}");
    }
}

#[test]
fn reads_unicode_display_text() {
    let text = one("allow.packages", "add", r#""nginx""#).replace(
        "Found on the host.",
        "\u{30db}\u{30b9}\u{30c8} \u{00e9}t\u{00e9} \u{4e2d}",
    );
    assert!(read(text.as_bytes()).is_ok());
}

#[test]
fn refuses_by_size_encoding_and_syntax() {
    let big = format!(
        "{}{}",
        one("level_b.enabled", "set", "true"),
        " ".repeat(MAX_BYTES)
    );
    assert_eq!(code(&big), codes::TOO_LARGE);
    assert_eq!(
        read(b"{\"schema\":\"\xff\"}").unwrap_err().code,
        codes::NOT_UTF8
    );
    for bad in ["", "{", "nope", "{} {}", "{}x", "[1,]", "{\"a\":1,}"] {
        assert_eq!(code(bad), codes::NOT_JSON, "{bad}");
    }
    for top in ["[]", "1", "\"x\"", "null", "true"] {
        assert_eq!(code(top), codes::NOT_OBJECT, "{top}");
    }
}

#[test]
fn exactly_max_bytes_is_read() {
    let base = one("level_b.enabled", "set", "true");
    let padded = format!("{base}{}", " ".repeat(MAX_BYTES - base.len()));
    assert_eq!(padded.len(), MAX_BYTES);
    assert!(read(padded.as_bytes()).is_ok());
}

#[test]
fn refuses_nesting_deeper_than_four_below_the_top() {
    // The option objects of an ask are four levels down: accepted.
    assert!(read(ask(Q).as_bytes()).is_ok());
    // One more level, anywhere, is refused before the shape is looked at.
    let deep = ask(&Q.replace(r#""text":"Yes""#, r#""text":["Yes"]"#));
    assert_eq!(code(&deep), codes::TOO_DEEP);
    let deep = one("level_b.enabled", "set", "[[[true]]]");
    assert_eq!(code(&deep), codes::TOO_DEEP);
    // Very deep nesting is refused too, not a crash.
    let very = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    assert!(matches!(code(&very), codes::TOO_DEEP | codes::NOT_JSON));
}

#[test]
fn refuses_duplicate_keys_at_every_level() {
    let top =
        format!(r#"{{"schema":"{SCHEMA}","schema":"{SCHEMA}","kind":"ask","questions":{Q}}}"#);
    assert_eq!(code(&top), codes::DUPLICATE_KEY);
    let inner = ask(&Q.replace(r#""id":"a","#, r#""id":"a","id":"c","#));
    assert_eq!(code(&inner), codes::DUPLICATE_KEY);
    let change =
        one("level_b.enabled", "set", "true").replace(r#""op":"set""#, r#""op":"set","op":"set""#);
    assert_eq!(code(&change), codes::DUPLICATE_KEY);
}

#[test]
fn refuses_bad_schema_and_kind() {
    let no_schema = r#"{"kind":"ask","questions":[]}"#;
    assert_eq!(code(no_schema), codes::MISSING_KEY);
    let wrong = ask(Q).replace(SCHEMA, "pezate-setup-proposal/2");
    assert_eq!(code(&wrong), codes::BAD_SCHEMA);
    let typed = ask(Q).replace(&format!("\"{SCHEMA}\""), "1");
    assert_eq!(code(&typed), codes::BAD_TYPE);
    let kind = ask(Q).replace(r#""kind":"ask""#, r#""kind":"apply""#);
    assert_eq!(code(&kind), codes::BAD_KIND);
    let no_kind = format!(r#"{{"schema":"{SCHEMA}","questions":{Q}}}"#);
    assert_eq!(code(&no_kind), codes::MISSING_KEY);
}

#[test]
fn refuses_unknown_and_missing_keys() {
    // The envelope: a key of the other kind, or any other key.
    let mixed = ask(Q).replace(r#""kind":"ask","#, r#""kind":"ask","summary":"x","#);
    assert_eq!(code(&mixed), codes::UNKNOWN_KEY);
    let extra = one("level_b.enabled", "set", "true").replace(r#""kind""#, r#""note":"x","kind""#);
    assert_eq!(code(&extra), codes::UNKNOWN_KEY);
    let no_summary = format!(
        r#"{{"schema":"{SCHEMA}","kind":"propose","changes":[{}]}}"#,
        change("level_b.enabled", "set", "true")
    );
    assert_eq!(code(&no_summary), codes::MISSING_KEY);
    // A question, an option and a change.
    let q = ask(&Q.replace(r#""id":"q1","#, r#""id":"q1","free":true,"#));
    assert_eq!(code(&q), codes::UNKNOWN_KEY);
    let o = ask(&Q.replace(r#"{"id":"b","text":"No"}"#, r#"{"id":"b"}"#));
    assert_eq!(code(&o), codes::MISSING_KEY);
    let c = one("level_b.enabled", "set", "true").replace(r#","reason":"Found on the host.""#, "");
    assert_eq!(code(&c), codes::MISSING_KEY);
    let c = one("level_b.enabled", "set", "true")
        .replace(r#""op":"set""#, r#""op":"set","mark":"none""#);
    assert_eq!(code(&c), codes::UNKNOWN_KEY);
}

#[test]
fn refuses_bad_types_and_shapes() {
    assert_eq!(code(&ask(r#"{"id":"q1"}"#)), codes::BAD_TYPE);
    assert_eq!(code(&ask("[1]")), codes::NOT_OBJECT);
    assert_eq!(code(&propose("[\"x\"]")), codes::NOT_OBJECT);
    assert_eq!(code(&propose("{}")), codes::BAD_TYPE);
    let opts = ask(&Q.replace(r#"{"id":"a","text":"Yes"}"#, "\"a\""));
    assert_eq!(code(&opts), codes::NOT_OBJECT);
    let id = ask(&Q.replace(r#""id":"q1""#, r#""id":1"#));
    assert_eq!(code(&id), codes::BAD_TYPE);
    let summary = one("level_b.enabled", "set", "true").replace(r#""Serve the web site.""#, "null");
    assert_eq!(code(&summary), codes::BAD_TYPE);
}

#[test]
fn refuses_question_and_option_counts() {
    assert_eq!(code(&ask("[]")), codes::QUESTIONS_COUNT);
    let q = |i: usize| Q[1..Q.len() - 1].replace("q1", &format!("q{i}"));
    let four: Vec<String> = (1..=4).map(q).collect();
    assert!(read(ask(&format!("[{}]", four.join(","))).as_bytes()).is_ok());
    let five: Vec<String> = (1..=5).map(q).collect();
    assert_eq!(
        code(&ask(&format!("[{}]", five.join(",")))),
        codes::QUESTIONS_COUNT
    );

    let with = |n: usize| {
        let opts: Vec<String> = (0..n)
            .map(|i| format!(r#"{{"id":"o{i}","text":"Option"}}"#))
            .collect();
        ask(&format!(
            r#"[{{"id":"q1","text":"Pick one","options":[{}]}}]"#,
            opts.join(",")
        ))
    };
    assert_eq!(code(&with(0)), codes::OPTIONS_COUNT);
    assert_eq!(code(&with(1)), codes::OPTIONS_COUNT);
    assert!(read(with(2).as_bytes()).is_ok());
    assert!(read(with(6).as_bytes()).is_ok());
    assert_eq!(code(&with(7)), codes::OPTIONS_COUNT);
}

#[test]
fn refuses_bad_and_duplicate_ids() {
    for bad in ["", "Q1", "q-1", "q_1", "123456789", "q 1", "\\u00e9"] {
        let text = ask(&Q.replace(r#""id":"q1""#, &format!(r#""id":"{bad}""#)));
        assert_eq!(code(&text), codes::BAD_ID, "{bad}");
    }
    assert!(read(ask(&Q.replace("q1", "12345678")).as_bytes()).is_ok());
    let two = format!("[{},{}]", &Q[1..Q.len() - 1], &Q[1..Q.len() - 1]);
    let e = read(ask(&two).as_bytes()).unwrap_err();
    assert_eq!((e.code, e.index), (codes::DUPLICATE_ID, Some(1)));
    let opt = ask(&Q.replace(r#""id":"b""#, r#""id":"a""#));
    assert_eq!(code(&opt), codes::DUPLICATE_ID);
}

#[test]
fn refuses_text_length() {
    for t in ["", " ", "   "] {
        let text = ask(&Q.replace("Does this host serve web pages?", t));
        assert_eq!(code(&text), codes::TEXT_LENGTH, "{t:?}");
    }
    let long = "x".repeat(MAX_TEXT_CHARS);
    assert!(read(
        one("level_b.enabled", "set", "true")
            .replace("Found on the host.", &long)
            .as_bytes()
    )
    .is_ok());
    let longer = "x".repeat(MAX_TEXT_CHARS + 1);
    let text = one("level_b.enabled", "set", "true").replace("Found on the host.", &longer);
    assert_eq!(code(&text), codes::TEXT_LENGTH);
    // Counted in characters, not bytes.
    let wide = "\u{4e2d}".repeat(MAX_TEXT_CHARS);
    assert!(read(
        one("level_b.enabled", "set", "true")
            .replace("Serve the web site.", &wide)
            .as_bytes()
    )
    .is_ok());
}

/// Every character class the rules refuse, in each display text, both
/// written raw in the JSON string (where JSON allows it) and escaped.
#[test]
fn refuses_escapes_bidi_and_invisible_characters_in_every_text() {
    let refused: &[u32] = &[
        0x00, 0x07, 0x08, 0x09, 0x0a, 0x0d, 0x1b, 0x1f, 0x7f, 0x80, 0x85, 0x9b, 0x9d, 0x9f, 0xad,
        0x34f, 0x61c, 0x115f, 0x180e, 0x200b, 0x200c, 0x200d, 0x200e, 0x200f, 0x2028, 0x2029,
        0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2060, 0x2061, 0x2064, 0x2066, 0x2067, 0x2068,
        0x2069, 0x206a, 0x3164, 0xe000, 0xfdd0, 0xfe0f, 0xfeff, 0xffa0, 0xfff9, 0xfffe, 0x1d173,
        0xe0001, 0xe0100, 0x10fffd,
    ];
    let places = [
        ("Does this host serve web pages?", true),
        ("Yes", true),
        ("Found on the host.", false),
        ("Serve the web site.", false),
    ];
    for &u in refused {
        let c = char::from_u32(u).unwrap();
        let escaped = if u > 0xffff {
            let v = u - 0x10000;
            format!(
                "\\u{:04x}\\u{:04x}",
                0xd800 + (v >> 10),
                0xdc00 + (v & 0x3ff)
            )
        } else {
            format!("\\u{u:04x}")
        };
        for (place, in_ask) in places {
            let base = if in_ask {
                ask(Q)
            } else {
                one("level_b.enabled", "set", "true")
            };
            let e = read(base.replace(place, &format!("ok{escaped}ok")).as_bytes()).unwrap_err();
            assert_eq!(e.code, codes::TEXT_CHAR, "U+{u:04X} in {place}");
            // Raw: JSON refuses raw controls below U+0020 itself.
            if u >= 0x20 {
                let raw = base.replace(place, &format!("ok{c}ok"));
                assert_eq!(code(&raw), codes::TEXT_CHAR, "raw U+{u:04X} in {place}");
            }
        }
    }
}

#[test]
fn a_terminal_escape_sequence_is_refused() {
    // ESC [ 2 J (clear screen), an OSC title, and the 8-bit CSI.
    for seq in ["\\u001b[2J", "\\u001b]0;x\\u0007", "\\u009b2J"] {
        let text = one("level_b.enabled", "set", "true")
            .replace("Found on the host.", &format!("a{seq}b"));
        assert_eq!(code(&text), codes::TEXT_CHAR, "{seq}");
    }
}

#[test]
fn refuses_unknown_and_kept_fields() {
    assert_eq!(
        code(&one("allow.everything", "add", "\"x\"")),
        codes::UNKNOWN_FIELD
    );
    assert_eq!(code(&one("", "add", "\"x\"")), codes::UNKNOWN_FIELD);
    assert_eq!(
        code(&one("ALLOW.PACKAGES", "add", "\"x\"")),
        codes::UNKNOWN_FIELD
    );
    assert_eq!(
        code(&one("allow.packages", "add", "\"nginx\"").replace("\"allow.packages\"", "1")),
        codes::BAD_TYPE
    );
}

/// Table A: every field the AI may not propose is refused by name, with
/// the fixed name as the error's field.
#[test]
fn refuses_every_field_of_table_a_that_the_ai_may_not_propose() {
    let kept = [
        ("approval.signers", "set", r#""/etc/pezate/other.d/""#),
        ("signers.d", "add", r#""ssh-ed25519 AAAA""#),
        ("group.pezate-admin", "add", r#""alice""#),
        ("start.pezate-fetch", "set", "true"),
        ("ai.endpoint", "set", r#""https://example.invalid/v1""#),
        ("ai.model", "set", r#""m""#),
        ("ai.auditor_model", "set", r#""m""#),
        ("ai.provider", "set", r#""openai""#),
        ("ai.ca_file", "set", r#""/etc/pezate/ca.pem""#),
        ("ai.timeout_sec", "set", "60"),
        ("ai.retries", "set", "1"),
        ("ai.api_key", "set", r#""sk-test-0000""#),
        ("ai.key_file", "set", r#""/tmp/k""#),
        ("ai.language", "set", r#""ja""#),
        ("ai.language_name", "set", r#""x""#),
        ("host.protection_level", "set", r#""PL0""#),
        ("repositories.official", "add", r#""archive""#),
        ("allow.file_paths", "add", r#""/etc/nginx/nginx.conf""#),
        ("level_b.sources", "set", r#""/etc/pezate/x/""#),
        ("snapshot.backend", "set", r#""none""#),
        // Only the root-only configuration, or the root end's own fixed
        // proposal, chooses the diff backup; never the AI's answer.
        ("snapshot.backend", "set", r#""diff-backup""#),
        ("scan.paths", "add", r#""/srv""#),
        ("notify.email", "set", r#""a@example.invalid""#),
        ("notify.webhook", "set", "true"),
        ("notify.allowed_hosts", "add", r#""example.invalid""#),
    ];
    for (field, op, value) in kept {
        let e = read(one(field, op, value).as_bytes()).unwrap_err();
        assert_eq!(e.code, codes::FIELD_NOT_PROPOSABLE, "{field}");
        let at = if field.starts_with("notify.") {
            "notify"
        } else {
            field
        };
        assert_eq!(e.field, Some(at), "{field}");
        assert_eq!(e.index, Some(0));
    }
    // Keys of these tables that do not exist are kept too, never unknown:
    // a new key there cannot become proposable by accident.
    for (field, table) in [
        ("ai.base_url", "ai"),
        ("host.name", "host"),
        ("notify.anything", "notify"),
        ("repositories.extra", "repositories"),
    ] {
        let e = read(one(field, "set", "true").as_bytes()).unwrap_err();
        assert_eq!(e.code, codes::FIELD_NOT_PROPOSABLE, "{field}");
        assert_eq!(e.field, Some(table), "{field}");
    }
    let e = read(one("approval.mode", "set", r#""dry-run""#).as_bytes()).unwrap_err();
    assert_eq!(e.code, codes::FIELD_NOT_SUPPORTED);
    assert_eq!(e.field, Some("approval.mode"));
}

#[test]
fn refuses_ops_that_the_field_does_not_take() {
    for (field, op, value) in [
        ("allow.packages", "set", r#""nginx""#),
        ("allow.units", "replace", r#""nginx.service""#),
        ("level_b.enabled", "add", "true"),
        ("snapshot.retain_days", "remove", "7"),
        ("healthcheck.ignore_ports", "set", "80"),
    ] {
        let e = read(one(field, op, value).as_bytes()).unwrap_err();
        assert_eq!(e.code, codes::BAD_OP, "{field} {op}");
        assert_eq!(e.field, Some(field));
    }
    let e = read(
        one("level_b.enabled", "set", "true")
            .replace(r#""op":"set""#, r#""op":true"#)
            .as_bytes(),
    )
    .unwrap_err();
    assert_eq!(e.code, codes::BAD_TYPE);
}

#[test]
fn refuses_values_of_another_type_range_or_character_set() {
    let bad = [
        ("allow.packages", "add", "1"),
        ("allow.packages", "add", r#""""#),
        ("allow.packages", "add", r#""-nginx""#),
        ("allow.packages", "add", r#""ngi nx""#),
        ("allow.packages", "add", r#""nginx;rm""#),
        ("allow.packages", "add", "\"ngin\\u00e9\""),
        ("allow.packages", "add", "\"nginx\\u202e\""),
        ("allow.units", "add", r#""a/b.service""#),
        ("allow.units", "add", "null"),
        ("allow.packages_all_security", "set", r#""true""#),
        ("allow.packages_all_security", "set", "1"),
        ("level_b.enabled", "set", "null"),
        ("rollback.mode", "set", r#""off""#),
        ("rollback.mode", "set", r#""Manual""#),
        ("approval.second_signer", "set", r#""both""#),
        ("snapshot.retain_days", "set", "0"),
        ("snapshot.retain_days", "set", "8"),
        ("snapshot.retain_days", "set", "365"),
        ("snapshot.retain_days", "set", "366"),
        ("snapshot.retain_days", "set", "-1"),
        ("snapshot.retain_days", "set", "7.0"),
        ("snapshot.retain_days", "set", r#""7""#),
        ("snapshot.config", "set", r#""ro ot""#),
        ("healthcheck.ignore_ports", "add", "0"),
        ("healthcheck.ignore_ports", "add", "65536"),
        ("healthcheck.ignore_ports", "add", r#""80""#),
        ("healthcheck.settle", "set", "301"),
        ("healthcheck.second_check_after", "set", "29"),
        ("healthcheck.second_check_after", "set", "86401"),
        ("healthcheck.second_check_after", "set", r#""5m""#),
        ("healthcheck.profiles", "add", r#""a b""#),
        ("allow.sysctl_keys", "add", r#""kernel x""#),
    ];
    for (field, op, value) in bad {
        let e = read(one(field, op, value).as_bytes()).unwrap_err();
        assert_eq!(e.code, codes::BAD_VALUE, "{field} {value}");
        assert_eq!(e.field, Some(field));
    }
    let long = format!("\"{}\"", "a".repeat(crate::MAX_NAME_BYTES + 1));
    assert_eq!(code(&one("allow.packages", "add", &long)), codes::BAD_VALUE);
    let max = format!("\"{}\"", "a".repeat(crate::MAX_NAME_BYTES));
    assert!(read(one("allow.packages", "add", &max).as_bytes()).is_ok());
}

#[test]
fn refuses_weakening_the_second_signer() {
    let e = read(one("approval.second_signer", "set", r#""same""#).as_bytes()).unwrap_err();
    assert_eq!(e.code, codes::WEAKENING);
    assert_eq!(e.field, Some("approval.second_signer"));
}

#[test]
fn refuses_change_counts() {
    assert_eq!(code(&propose("[]")), codes::CHANGES_COUNT);
    let many = |n: u32| {
        let list: Vec<String> = (0..n)
            .map(|i| change("allow.packages", "add", &format!("\"pkg{i}\"")))
            .collect();
        propose(&format!("[{}]", list.join(",")))
    };
    assert!(read(many(MAX_CHANGES as u32).as_bytes()).is_ok());
    assert_eq!(code(&many(MAX_CHANGES as u32 + 1)), codes::CHANGES_COUNT);
}

#[test]
fn refuses_duplicate_and_conflicting_changes() {
    let two = |a: String, b: String| propose(&format!("[{a},{b}]"));
    let e = read(
        two(
            change("allow.packages", "add", r#""nginx""#),
            change("allow.packages", "add", r#""nginx""#),
        )
        .as_bytes(),
    )
    .unwrap_err();
    assert_eq!(
        e,
        Error {
            code: codes::DUPLICATE_CHANGE,
            field: Some("allow.packages"),
            index: Some(1)
        }
    );
    for (a, b) in [
        (
            change("allow.units", "add", r#""nginx.service""#),
            change("allow.units", "remove", r#""nginx.service""#),
        ),
        (
            change("allow.units", "remove", r#""nginx.service""#),
            change("allow.units", "add", r#""nginx.service""#),
        ),
        (
            change("snapshot.retain_days", "set", "6"),
            change("snapshot.retain_days", "set", "7"),
        ),
        (
            change("level_b.enabled", "set", "true"),
            change("level_b.enabled", "set", "false"),
        ),
    ] {
        let e = read(two(a, b).as_bytes()).unwrap_err();
        assert_eq!((e.code, e.index), (codes::CONFLICTING_CHANGE, Some(1)));
    }
    let same_set = two(
        change("level_b.enabled", "set", "true"),
        change("level_b.enabled", "set", "true"),
    );
    assert_eq!(code(&same_set), codes::DUPLICATE_CHANGE);
    // Different values of one list are fine.
    assert!(read(
        two(
            change("allow.packages", "add", r#""nginx""#),
            change("allow.packages", "remove", r#""apache2""#),
        )
        .as_bytes()
    )
    .is_ok());
}

#[test]
fn the_first_problem_wins_and_names_its_change() {
    let text = propose(&format!(
        "[{},{},{}]",
        change("allow.packages", "add", r#""nginx""#),
        change("ai.endpoint", "set", r#""https://x.invalid""#),
        change("allow.units", "add", "1"),
    ));
    let e = read(text.as_bytes()).unwrap_err();
    assert_eq!(e.code, codes::FIELD_NOT_PROPOSABLE);
    assert_eq!(e.index, Some(1));
}

#[test]
fn errors_never_carry_the_ai_text() {
    let text = one("a\u{202e}ttack", "add", "\"x\"");
    let e = read(text.as_bytes()).unwrap_err();
    assert_eq!(
        e.to_string(),
        "proposal_unknown_field (changes.field, item 0)"
    );
}

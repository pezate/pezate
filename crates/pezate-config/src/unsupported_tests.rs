// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The approval settings this version does not support
//! (`approval.mode = "dry-run"`, `approval.maintenance_window`): refused
//! by [`parse`] as [`NOT_SUPPORTED`], dropped and reported by the
//! protective components' reading path ([`parse_dropping_replaced_for`]).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const MODE: &str = "approval.mode";
const WINDOW: &str = "approval.maintenance_window";
const OLD: &str = "snapshot.allow_without_snapshot";

fn refused(text: &str) -> Error {
    match parse(text.as_bytes()) {
        Ok(_) => panic!("accepted:\n{text}"),
        Err(e) => e,
    }
}

#[test]
fn the_list_names_the_two_settings_with_plain_hints() {
    let fields: Vec<&str> = NOT_SUPPORTED_SETTINGS.iter().map(|s| s.field).collect();
    assert_eq!(fields, [MODE, WINDOW]);
    for s in NOT_SUPPORTED_SETTINGS {
        let hint = Error::at(NOT_SUPPORTED, s.field).hint().expect("hint");
        assert_eq!(hint, s.hint);
        assert!(hint.is_ascii() && hint.contains(s.field), "{}", s.field);
        assert!(hint.contains("not supported"), "{}", s.field);
    }
    assert_eq!(Error::at(NOT_SUPPORTED, "approval.signers").hint(), None);
    assert_eq!(Error::new(NOT_SUPPORTED).hint(), None);
}

#[test]
fn dry_run_mode_is_refused_by_name() {
    let want = Error::at(NOT_SUPPORTED, MODE);
    for text in [
        "[approval]\nmode = \"dry-run\"\n",
        "[approval]\n\"mode\" = \"dry-run\"\n",
        "[approval]\nmode = 'dry-run'\n",
        "approval.mode = \"dry-run\"\n",
        "approval = { mode = \"dry-run\" }\n",
        "[approval]\nmode = \"dry-run\"\nsigners = \"/etc/pezate/signers.d/\"\n",
    ] {
        assert_eq!(refused(text), want, "{text}");
    }
    let shown = want.to_string();
    assert!(
        shown.starts_with("not_supported (approval.mode): "),
        "{shown}"
    );
    assert!(shown.contains("\"manual\""), "{shown}");
    // Only that exact value: other spellings are not a known mode at all.
    for v in [
        "\"Dry-Run\"",
        "\"dry_run\"",
        "\"dry-run \"",
        "\"dryrun\"",
        "1",
    ] {
        let e = refused(&format!("[approval]\nmode = {v}\n"));
        assert_eq!(e, Error::new("bad_toml"), "{v}");
    }
}

#[test]
fn maintenance_window_is_refused_with_any_value() {
    let want = Error::at(NOT_SUPPORTED, WINDOW);
    for v in [
        "\"Sun 03:00-05:00\"",
        "\"Sat 23:00-01:00\"",
        "\"\"",
        "\"SECRET-LOOKING-TEXT\"",
        "3",
        "true",
        "[]",
        "{ a = 1 }",
        "1979-05-27",
    ] {
        let text = format!("[approval]\nmaintenance_window = {v}\n");
        let e = refused(&text);
        assert_eq!(e, want, "{v}");
        assert!(!e.to_string().contains("SECRET"));
    }
    for text in [
        "approval.maintenance_window = \"Sun 03:00-05:00\"\n",
        "approval = { maintenance_window = \"Sun 03:00-05:00\" }\n",
        "[approval]\nmode = \"manual\"\nmaintenance_window = \"Sun 03:00-05:00\"\n",
    ] {
        assert_eq!(refused(text), want, "{text}");
    }
    // In another table it is just an unknown key.
    assert_eq!(
        refused("[snapshot]\nmaintenance_window = \"Sun 03:00-05:00\"\n"),
        Error::new("bad_toml")
    );
}

#[test]
fn order_of_the_refusals() {
    // Both written: the mode first, in the order of the list.
    let both = "[approval]\nmaintenance_window = 1\nmode = \"dry-run\"\n";
    assert_eq!(refused(both), Error::at(NOT_SUPPORTED, MODE));
    // A replaced key comes before an unsupported setting.
    let text = format!("{both}[snapshot]\nallow_without_snapshot = true\n");
    assert_eq!(refused(&text), Error::at(REPLACED_KEY, OLD));
    // An unsupported setting comes before the shape and every value check.
    for extra in ["[nope]\n", "[snapshot]\nretain_days = 0\n", "x = 1\n"] {
        let text = format!("[approval]\nmaintenance_window = 1\n{extra}");
        assert_eq!(refused(&text), Error::at(NOT_SUPPORTED, WINDOW), "{extra}");
    }
}

#[test]
fn manual_and_the_automatic_modes_read_as_before() {
    for text in ["", "[approval]\n", "[approval]\nmode = \"manual\"\n"] {
        let c = parse(text.as_bytes()).unwrap();
        assert_eq!(c.approval.mode, Mode::Manual, "{text:?}");
        let (d, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
        assert_eq!(d, c, "{text:?}");
        assert!(found.is_empty(), "{text:?}");
    }
    // `auto-kev` is known and still refused by its own code, on both
    // paths; `auto-low-risk` is read on both.
    let text = "[approval]\nmode = \"auto-kev\"\n";
    let want = Error::at("auto_approval_not_available", MODE);
    assert_eq!(refused(text), want);
    assert_eq!(parse_dropping_replaced(text.as_bytes()).unwrap_err(), want);
    let text = "[approval]\nmode = \"auto-low-risk\"\n";
    assert_eq!(
        parse(text.as_bytes()).unwrap().approval.mode,
        Mode::AutoLowRisk
    );
    let (d, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
    assert_eq!(
        (d.approval.mode, found.is_empty()),
        (Mode::AutoLowRisk, true)
    );
}

/// The protective path drops each setting and reports it: the
/// configuration is the one of the file without the line, and a dropped
/// mode is `manual`.
#[test]
fn protective_path_drops_and_reports_them() {
    let rest = "signers = \"/etc/pezate/signers.d/\"\nsecond_signer = \"other\"\n\
                [snapshot]\nconfig = \"sys\"\n";
    let base = format!("[approval]\n{rest}");
    let want = parse(base.as_bytes()).unwrap();
    for (lines, found) in [
        ("mode = \"dry-run\"\n", vec![MODE]),
        ("maintenance_window = \"Sun 03:00-05:00\"\n", vec![WINDOW]),
        ("maintenance_window = { a = 1 }\n", vec![WINDOW]),
        ("maintenance_window = 3\n", vec![WINDOW]),
        (
            "maintenance_window = \"x\"\nmode = \"dry-run\"\n",
            vec![MODE, WINDOW],
        ),
    ] {
        let text = format!("[approval]\n{lines}{rest}");
        assert_eq!(refused(&text).code, NOT_SUPPORTED, "{text}");
        let (c, got) = parse_dropping_replaced(text.as_bytes()).unwrap();
        assert_eq!(c, want, "{text}");
        assert_eq!(c.approval.mode, Mode::Manual, "{text}");
        assert_eq!(got, found, "{text}");
        let (c, got) = parse_dropping_replaced_for(text.as_bytes(), Format::Rpm).unwrap();
        assert_eq!(c, parse_for(base.as_bytes(), Format::Rpm).unwrap());
        assert_eq!(got, found, "{text}");
    }
    // Other spellings, and a table left empty.
    for text in [
        "approval.mode = \"dry-run\"\n",
        "approval = { mode = \"dry-run\", maintenance_window = 1 }\n",
        "[approval]\nmaintenance_window = \"Sun 03:00-05:00\"\n",
    ] {
        let (c, _) = parse_dropping_replaced(text.as_bytes()).unwrap();
        assert_eq!(c, parse(b"").unwrap(), "{text}");
    }
    // With a replaced key: the replaced keys first, then these.
    let text = "[approval]\nmode = \"dry-run\"\nmaintenance_window = 1\n\
                [snapshot]\nallow_without_snapshot = true\nconfig = \"sys\"\n";
    let (c, got) = parse_dropping_replaced(text.as_bytes()).unwrap();
    assert_eq!(c, parse(b"[snapshot]\nconfig = \"sys\"\n").unwrap());
    assert_eq!(got, [OLD, MODE, WINDOW]);
}

/// Every other problem is still an error on the protective path, the
/// same as without the dropped lines.
#[test]
fn protective_path_keeps_every_other_error() {
    let dropped = "mode = \"dry-run\"\nmaintenance_window = 1\n";
    for (extra, want) in [
        ("second_signer = \"nobody\"\n", Error::new("bad_toml")),
        (
            "signers = \"relative/\"\n",
            refused("[approval]\nsigners = \"relative/\"\n"),
        ),
        ("nope = 1\n", Error::new("bad_toml")),
        (
            "[snapshot]\nretain_days = 0\n",
            Error::at("bad_retain_days", "snapshot.retain_days"),
        ),
        (
            "[notify]\nslack_webhook = \"x\"\n",
            Error::at(SECRET_IN_CONFIG, "notify.slack_webhook"),
        ),
    ] {
        let plain = format!("[approval]\n{extra}");
        assert_eq!(refused(&plain), want, "{plain}");
        let text = format!("[approval]\n{dropped}{extra}");
        assert_eq!(
            parse_dropping_replaced(text.as_bytes()).unwrap_err(),
            want,
            "{text}"
        );
    }
    // Two modes are still a duplicate key, refused by TOML.
    let text = "[approval]\nmode = \"dry-run\"\nmode = \"manual\"\n";
    assert_eq!(
        parse_dropping_replaced(text.as_bytes()).unwrap_err(),
        Error::new("bad_toml")
    );
}

/// Each key the protective path drops has the reason the strict path
/// refuses it with: only the key another key replaced is `replaced_key`;
/// a setting this version does not support is `not_supported`, and the
/// `[host]` drops keep their own codes.
#[test]
fn each_dropped_key_has_its_own_reason() {
    let text = "[approval]\nmode = \"dry-run\"\nmaintenance_window = 1\n\
                [snapshot]\nallow_without_snapshot = true\n\
                [host]\nprotection_level = \"x\"\n";
    let (_, got) = parse_dropping_replaced(text.as_bytes()).unwrap();
    let reasons: Vec<(&str, &str)> = got.iter().map(|f| (*f, dropped_reason(f))).collect();
    assert_eq!(
        reasons,
        [
            (OLD, REPLACED_KEY),
            (MODE, NOT_SUPPORTED),
            (WINDOW, NOT_SUPPORTED),
            ("host.protection_level", BAD_PROTECTION_LEVEL),
        ]
    );
    let (_, got) = parse_dropping_replaced(b"[host]\nprotection = 1\n").unwrap();
    assert_eq!(got, ["host"]);
    assert_eq!(dropped_reason("host"), "bad_toml");
    // Each reason is the code the strict path refuses the key with.
    for (line, field) in [
        ("[snapshot]\nallow_without_snapshot = true\n", OLD),
        ("[approval]\nmode = \"dry-run\"\n", MODE),
        ("[approval]\nmaintenance_window = 1\n", WINDOW),
    ] {
        assert_eq!(refused(line).code, dropped_reason(field), "{line}");
    }
    assert_eq!(
        refused("[host]\nprotection = 1\n").code,
        dropped_reason("host")
    );
    assert_eq!(
        parse(b"[host]\nprotection_level = \"x\"\n")
            .unwrap()
            .host
            .problem()
            .map(|e| e.code),
        Some(dropped_reason("host.protection_level"))
    );
}

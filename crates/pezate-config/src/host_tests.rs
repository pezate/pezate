// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of `[host] protection_level`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use pezate_plan_model::protection_level::ALL;

const F: &str = "host.protection_level";

fn level_line(v: &str) -> String {
    format!("[host]\nprotection_level = {v}\n")
}

/// Values that are not one of the four names: unknown names, another
/// case, spaces, bare digits, other types.
const BAD: &[&str] = &[
    "\"\"",
    "\"pl1\"",
    "\"Pl0\"",
    "\"PL4\"",
    "\"PL5\"",
    "\"PL 1\"",
    "\" PL1\"",
    "\"PL1 \"",
    "\"PL01\"",
    "\"1\"",
    "1",
    "0",
    "true",
    "1.0",
    "1979-05-27",
    "[\"PL1\"]",
    "[]",
];

#[test]
fn every_level_reads_and_none_means_not_declared() {
    for l in ALL {
        let text = level_line(&format!("\"{}\"", l.as_str()));
        let c = parse(text.as_bytes()).unwrap();
        assert_eq!(c.host.protection_level, Declaration::Declared(*l), "{text}");
        assert_eq!(c.host.protection_level.effective(), *l);
        assert_eq!(c.host.problem(), None);
        // The protective path reads it the same, and drops nothing.
        let (d, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
        assert_eq!(d, c);
        assert!(found.is_empty());
    }
    for text in ["", "[host]\n"] {
        let c = parse(text.as_bytes()).unwrap();
        assert_eq!(
            c.host.protection_level,
            Declaration::NotDeclared,
            "{text:?}"
        );
        assert_eq!(c.host.protection_level.effective(), ProtectionLevel::Pl2);
        assert!(!c.host.protection_level.applies());
        assert_eq!(c.host.problem(), None);
    }
}

/// A bad value never refuses the file (no reader stops on it): the strict
/// path keeps it as invalid, treated as Protect-2, with its own code.
#[test]
fn a_bad_level_is_invalid_and_treated_as_pl2() {
    for v in BAD {
        let text = format!("{}[snapshot]\nconfig = \"sys\"\n", level_line(v));
        for c in [
            parse(text.as_bytes()).unwrap(),
            parse_for(text.as_bytes(), Format::Rpm).unwrap(),
        ] {
            assert_eq!(c.host.protection_level, Declaration::Invalid, "{text}");
            assert_eq!(c.host.protection_level.effective(), ProtectionLevel::Pl2);
            assert!(!c.host.protection_level.applies());
            assert_eq!(c.host.problem(), Some(Error::at(BAD_PROTECTION_LEVEL, F)));
            assert_eq!(c.snapshot.config, "sys");
        }
    }
    // A table as the value is a shape error, as everywhere on this path.
    assert_eq!(
        parse(level_line("{ a = 1 }").as_bytes()).unwrap_err(),
        Error::new("bad_toml")
    );
    // Unknown keys in the table are refused as in every table.
    assert_eq!(
        parse(b"[host]\nprotection = \"PL1\"\n").unwrap_err(),
        Error::new("bad_toml")
    );
}

/// The protective components drop a bad level, of any type or shape, and
/// record it last; the rest of the file reads as without the line.
#[test]
fn protective_path_drops_and_records_a_bad_level() {
    let rest = "[snapshot]\nconfig = \"sys\"\n";
    let want = parse(rest.as_bytes()).unwrap();
    for v in BAD.iter().chain(&["{ a = 1 }", "[{ a = 1 }]"]) {
        let text = format!("{}{rest}", level_line(v));
        let (c, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
        assert_eq!(c, want, "{text}");
        assert_eq!(found, [F], "{text}");
    }
    let text = format!(
        "[approval]\nmode = \"dry-run\"\n{}[snapshot]\nallow_without_snapshot = true\n",
        level_line("\"x\"")
    );
    let (_, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
    assert_eq!(
        found,
        ["snapshot.allow_without_snapshot", "approval.mode", F]
    );
    // Every other problem is still an error there.
    let text = format!("{}[snapshot]\nretain_days = 0\n", level_line("\"x\""));
    assert_eq!(
        parse_dropping_replaced(text.as_bytes()).unwrap_err(),
        Error::at("bad_retain_days", "snapshot.retain_days")
    );
}

/// An unknown key in `[host]`: the strict path refuses the file as for
/// every table; the protective path drops the whole table and records it
/// as `host`, and reads the rest of the file as without it.
#[test]
fn an_unknown_key_in_host_drops_the_table_on_the_protective_path() {
    let rest = "[snapshot]\nconfig = \"sys\"\n";
    let want = parse(rest.as_bytes()).unwrap();
    for host in [
        "[host]\nprotection = \"PL1\"\n",
        "[host]\nprotection_level = \"PL1\"\nextra = 1\n",
        "[host]\nprotection_level = \"x\"\nnote = { a = 1 }\n",
        "host = 1\n",
        "host = [\"PL1\"]\n",
    ] {
        let text = format!("{host}{rest}");
        assert_eq!(
            parse(text.as_bytes()).unwrap_err(),
            Error::new("bad_toml"),
            "{text}"
        );
        let (c, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
        assert_eq!(c, want, "{text}");
        assert_eq!(c.host.protection_level, Declaration::NotDeclared);
        assert_eq!(found, ["host"], "{text}");
        let (_, found) = parse_dropping_replaced_for(text.as_bytes(), Format::Rpm).unwrap();
        assert_eq!(found, ["host"], "{text}");
    }
    // After the other dropped keys.
    let text = "[host]\nprotection = 1\n[snapshot]\nallow_without_snapshot = true\n";
    let (_, found) = parse_dropping_replaced(text.as_bytes()).unwrap();
    assert_eq!(found, ["snapshot.allow_without_snapshot", "host"]);
}

#[test]
fn the_level_is_not_part_of_the_polkit_rules_input() {
    let a = parse(b"").unwrap();
    let b = parse(level_line("\"PL1\"").as_bytes()).unwrap();
    assert_eq!(
        applied::rules_input_sha256(&a).unwrap(),
        applied::rules_input_sha256(&b).unwrap()
    );
}

/// The public names of the levels, other spellings and lists are not a
/// level in the file: each is invalid and treated as Protect-2.
#[test]
fn a_public_level_name_or_a_list_is_not_a_level() {
    for v in [
        "\"Protect-0\"",
        "\"Protect-1\"",
        "\"protect-0\"",
        "\"PL-0\"",
        "\"P L0\"",
        "\"PL0,PL1\"",
        "\"PL0 PL1\"",
        "\"PL0\\n\"",
        "\"\\tPL0\"",
        "[\"PL0\", \"PL1\"]",
        "-1",
    ] {
        let c = parse(level_line(v).as_bytes()).unwrap();
        assert_eq!(c.host.protection_level, Declaration::Invalid, "{v}");
        assert!(!c.host.protection_level.applies(), "{v}");
        assert_eq!(c.host.protection_level.effective(), ProtectionLevel::Pl2);
    }
}

/// No setting widens which levels are approved automatically or names
/// the judge of data: such keys are unknown, and the file is refused as
/// for any unknown key. The file without them reads.
#[test]
fn no_setting_widens_the_levels_or_names_a_judge() {
    let good = "[approval]\nmode = \"manual\"\n[host]\nprotection_level = \"PL1\"\n";
    assert!(parse(good.as_bytes()).is_ok());
    for extra in [
        "[approval]\nmode = \"manual\"\nauto_levels = [\"PL0\", \"PL1\"]\n",
        "[approval]\nmode = \"manual\"\nauto_protection_level = \"PL1\"\n",
        "[approval]\nmode = \"manual\"\ndata_judge = \"none\"\n",
        "[host]\nprotection_level = \"PL1\"\nauto_level = \"PL0\"\n",
        "[host]\nprotection_level = \"PL1\"\ndata_judge = \"none\"\n",
        "[auto]\nlevels = [\"PL1\"]\n",
        "[data_judge]\nkind = \"none\"\n",
    ] {
        assert_eq!(
            parse(extra.as_bytes()).unwrap_err(),
            Error::new("bad_toml"),
            "{extra}"
        );
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The renamed table `[l3]`, now `[level_b]`: refused by its name,
//! nothing in it read, never a silent fall back to the defaults.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

fn refused(text: &str) -> Error {
    parse(text.as_bytes()).unwrap_err()
}

/// `[l3]` is `config_section_renamed` at `l3` whatever it holds (valid
/// keys, a wrong type, an unknown key, nothing), next to `[level_b]` and
/// before any other error; its hint names the new table.
#[test]
fn the_old_level_b_table_is_refused_by_its_name() {
    let want = Error::at(CONFIG_SECTION_RENAMED, "l3");
    for body in [
        "",
        "enabled = false\n",
        "enabled = true\nsources = \"/etc/pezate/sources.d/\"\n",
        "enabled = \"no\"\n",
        "unknown = 1\n",
        "sources = \"/tmp/\"\n",
    ] {
        let text = format!("[l3]\n{body}");
        assert_eq!(refused(&text), want, "{body}");
        assert_eq!(
            parse_for(text.as_bytes(), Format::Rpm).unwrap_err(),
            want,
            "{body}"
        );
        // Beside the new table, and before another error.
        let both = format!("[level_b]\nenabled = false\n{text}[nope]\n");
        assert_eq!(refused(&both), want, "{body}");
        let before_replaced = format!("[snapshot]\nallow_without_snapshot = true\n{text}");
        assert_eq!(refused(&before_replaced), want, "{body}");
    }
    // The dotted and inline spellings are the same table.
    assert_eq!(refused("l3.enabled = false\n"), want);
    assert_eq!(refused("l3 = { enabled = false }\n"), want);
    let hint = want.hint().unwrap();
    assert!(
        hint.contains("[level_b]") && hint.contains("[l3]"),
        "{hint}"
    );
    assert!(hint.is_ascii());
    assert!(want.to_string().contains("[level_b]"));
    for (table, hint) in RENAMED_SECTIONS {
        assert_eq!(Error::at(CONFIG_SECTION_RENAMED, table).hint(), Some(*hint));
    }
    assert_eq!(Error::new(CONFIG_SECTION_RENAMED).hint(), None);
}

/// The new table reads as before; the old one never stands in for it, so
/// `enabled = false` written under `[l3]` never becomes the default `true`
/// on the strict path.
#[test]
fn the_new_table_reads_and_the_old_never_falls_back() {
    let c = parse(b"[level_b]\nenabled = false\n").unwrap();
    assert!(!c.level_b.enabled);
    assert!(parse(b"").unwrap().level_b.enabled);
    assert!(parse(b"[l3]\nenabled = false\n").is_err());
    // `level_b` in another spelling is only an unknown table.
    assert_eq!(refused("[level-b]\n"), Error::new("bad_toml"));
    assert_eq!(refused("[L3]\n"), Error::new("bad_toml"));
}

/// The protective path drops the old table whole and names it, with its
/// own reason, first; every other key reads as without it.
#[test]
fn the_protective_path_drops_the_old_table_and_says_so() {
    let text =
        b"[l3]\nenabled = \"x\"\n[snapshot]\nallow_without_snapshot = true\nretain_days = 7\n";
    let (c, found) = parse_dropping_replaced(text).unwrap();
    assert_eq!(found, ["l3", "snapshot.allow_without_snapshot"]);
    assert_eq!(dropped_reason("l3"), CONFIG_SECTION_RENAMED);
    assert_eq!(dropped_reason("level_b"), "bad_toml");
    assert_eq!(c.snapshot.retain_days, 7);
    // The status codes still pass only words from their fixed list.
    #[cfg(feature = "secret-files")]
    assert!(crate::notify_status::CODES.contains(&CONFIG_SECTION_RENAMED));
}

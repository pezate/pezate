// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the crate's tables and limits.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use crate::table::{self, Field, Mark, Rule, FIELDS, NOT_IN_SETUP, NOT_SUPPORTED, PERSON_ONLY};
use crate::{codes, text};

/// Root links this crate: it must not pull in the AI client, the model
/// code or any network crate.
#[test]
fn dependencies_stay_small() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let manifest: toml::Table = toml::from_str(&text).unwrap();
    let deps = manifest["dependencies"].as_table().unwrap();
    let names: Vec<&String> = deps.keys().collect();
    assert_eq!(
        names,
        ["pezate-config", "pezate-pkgver", "serde", "serde_json"]
    );
    assert!(deps["pezate-config"].get("features").is_none());
    assert!(deps["serde"].is_str());
    assert!(deps["serde_json"].is_str());
    let dev = manifest["dev-dependencies"].as_table().unwrap();
    let dev_names: Vec<&String> = dev.keys().collect();
    assert_eq!(dev_names, ["toml"]);
    for section in ["build-dependencies", "target", "features"] {
        assert!(!manifest.contains_key(section), "{section}");
    }
}

#[test]
fn codes_are_distinct_and_fixed() {
    let mut all = codes::ALL.to_vec();
    all.sort_unstable();
    let n = all.len();
    all.dedup();
    assert_eq!(all.len(), n);
    for c in codes::ALL {
        assert!(c.starts_with("proposal_"), "{c}");
        assert!(
            c.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{c}"
        );
    }
}

#[test]
fn every_field_has_one_rule() {
    for f in FIELDS {
        assert_eq!(table::rule(f.as_str()), Some(Rule::Proposable(*f)));
        assert!(!f.ops().is_empty());
    }
    let names: Vec<&str> = PERSON_ONLY
        .iter()
        .map(|(n, _)| *n)
        .chain(NOT_IN_SETUP.iter().copied())
        .chain(NOT_SUPPORTED.iter().copied())
        .chain(FIELDS.iter().map(|f| f.as_str()))
        .collect();
    let mut sorted = names.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), names.len(), "a name with two rules");
    for (n, mark) in PERSON_ONLY {
        assert_eq!(table::rule(n), Some(Rule::PersonOnly(*mark)), "{n}");
    }
    assert_eq!(table::rule("allow.packages_none"), None);
}

/// Table A, line by line: the fields the AI may not propose.
#[test]
fn table_a_keeps_the_person_only_fields_with_their_marks() {
    let want = [
        ("approval.signers", Some(Mark::Approver)),
        ("signers.d", Some(Mark::Approver)),
        ("group.pezate-admin", Some(Mark::Group)),
        ("start.pezate-fetch", Some(Mark::Start)),
        ("ai.endpoint", Some(Mark::Destination)),
        ("ai.model", Some(Mark::Destination)),
        ("ai.auditor_model", Some(Mark::Destination)),
        ("ai.timeout_sec", Some(Mark::Destination)),
        ("ai.retries", Some(Mark::Destination)),
        ("ai.key_file", Some(Mark::Destination)),
        ("host.protection_level", Some(Mark::Lower)),
        ("repositories.official", Some(Mark::Lower)),
        ("ai.language", None),
    ];
    for (n, mark) in want {
        assert_eq!(table::rule(n), Some(Rule::PersonOnly(mark)), "{n}");
    }
    for n in [
        "allow.file_paths",
        "level_b.sources",
        "snapshot.backend",
        "scan.paths",
        "notify.email",
    ] {
        assert_eq!(table::rule(n), Some(Rule::NotInSetup), "{n}");
    }
    assert_eq!(table::rule("approval.mode"), Some(Rule::NotSupported));
}

#[test]
fn mark_labels_are_the_fixed_words() {
    let labels: Vec<&str> = [
        Mark::Widen,
        Mark::Narrow,
        Mark::Lower,
        Mark::Remove,
        Mark::Destination,
        Mark::Approver,
        Mark::Group,
        Mark::Start,
    ]
    .iter()
    .map(|m| m.label())
    .collect();
    assert_eq!(
        labels,
        [
            "[WIDEN]",
            "[NARROW]",
            "[LOWER]",
            "[REMOVE]",
            "[DESTINATION]",
            "[APPROVER]",
            "[GROUP]",
            "[START]"
        ]
    );
}

#[test]
fn second_signer_takes_only_other_and_lists_take_add_and_remove() {
    assert_eq!(Field::AllowPackages.ops(), table::LIST_OPS);
    assert_eq!(Field::HealthcheckIgnorePorts.ops(), table::LIST_OPS);
    assert_eq!(Field::LevelBEnabled.ops(), table::SET_OP);
    assert_eq!(Field::ApprovalSecondSigner.ops(), table::SET_OP);
}

#[test]
fn text_allows_ordinary_writing() {
    for s in [
        "Allow nginx updates.",
        "\u{00e9}t\u{00e9} \u{00fc}ber",
        "\u{65e5}\u{672c}\u{8a9e}\u{306e}\u{6587}",
        "\u{d55c}\u{ad6d}\u{c5b4}",
        "\u{0627}\u{0644}\u{0639}\u{0631}\u{0628}\u{064a}\u{0629}",
        "a\u{3000}b",
        "\u{1f600}",
    ] {
        assert!(text::check(s, "t").is_ok(), "{s}");
    }
}

/// `snapshot.backend` stays out of the AI's reach: neither proposable
/// nor a person's question of the front. Only the root end of setup
/// proposes the diff backup, from its own fixed code.
#[test]
fn the_snapshot_backend_is_not_in_setup() {
    assert_eq!(
        crate::table::rule("snapshot.backend"),
        Some(crate::Rule::NotInSetup)
    );
}

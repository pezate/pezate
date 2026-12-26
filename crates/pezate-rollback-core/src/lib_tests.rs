// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

/// The root rollback helper links this library; it stays without I/O and
/// pulls in nothing but the plan model and serde.
#[test]
fn dependencies_stay_small() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let manifest: toml::Table = toml::from_str(&text).unwrap();
    let deps: Vec<&String> = manifest["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(deps, ["pezate-plan-model", "serde", "serde_json"]);
    for section in ["build-dependencies", "target"] {
        assert!(!manifest.contains_key(section), "{section}");
    }
}

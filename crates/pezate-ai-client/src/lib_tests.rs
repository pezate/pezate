// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// The programs that call the model link this library; it pulls in
/// nothing but the configuration's one-line rule, the model interface, the safe open, rustix with `std` and
/// `fs`, and serde_json. No TLS or HTTP stack.
#[test]
fn dependencies_stay_small() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let manifest: toml::Table = toml::from_str(&text).unwrap();
    let deps = manifest["dependencies"].as_table().unwrap();
    let names: Vec<&String> = deps.keys().collect();
    assert_eq!(
        names,
        [
            "pezate-config",
            "pezate-model",
            "pezate-safe-open",
            "rustix",
            "serde_json"
        ]
    );
    let features: Vec<&str> = deps["rustix"]["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    assert_eq!(features, ["std", "fs"]);
    assert_eq!(deps["rustix"]["default-features"].as_bool(), Some(false));
    assert!(deps["pezate-config"].get("features").is_none());
    assert!(deps["pezate-model"].get("features").is_none());
    assert!(deps["serde_json"].is_str());
    for section in ["build-dependencies", "target", "features"] {
        assert!(!manifest.contains_key(section), "{section}");
    }
}

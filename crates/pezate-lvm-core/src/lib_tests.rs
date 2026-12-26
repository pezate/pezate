// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used)]

/// The root helper links this library; it stays without I/O and pulls in
/// nothing but the plan model and serde.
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

/// No module of this crate names a file, process, clock or socket API.
#[test]
fn sources_do_no_io() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src");
    let mut seen = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if name.ends_with("_tests.rs") {
            continue;
        }
        seen += 1;
        let text = std::fs::read_to_string(&path).unwrap();
        for word in [
            "std::fs",
            "std::process",
            "std::net",
            "std::time",
            "std::env",
            "std::io",
            "std::os",
        ] {
            assert!(!text.contains(word), "{name} uses {word}");
        }
    }
    assert!(seen >= 10, "{seen}");
}

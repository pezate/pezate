// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The gzip reader is pure Rust: `flate2` with its `miniz_oxide`
//! backend only, and no C zlib anywhere in the build.
//!
//! As the other dependency tests do, this asks cargo for the resolved
//! graph (`cargo metadata`, from Cargo.lock and the local registry,
//! offline) and refuses any C zlib crate or a C build tool for one in
//! the whole lock file, whoever uses it, and checks what `flate2` links.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use serde_json::Value;

/// C zlib and its build tooling: none may be in the lock file.
const FORBIDDEN: &[&str] = &[
    "libz-sys",
    "libz-ng-sys",
    "zlib-ng",
    "cloudflare-zlib-sys",
    "cmake",
];

fn metadata() -> Value {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--all-features",
            "--locked",
            "--offline",
        ])
        .arg("--manifest-path")
        .arg(&manifest)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn gzip_is_pure_rust() {
    let v = metadata();
    let mut name_of = BTreeMap::<String, String>::new();
    for p in v["packages"].as_array().unwrap() {
        name_of.insert(
            p["id"].as_str().unwrap().to_string(),
            p["name"].as_str().unwrap().to_string(),
        );
    }
    let all: BTreeSet<&str> = name_of.values().map(String::as_str).collect();
    for f in FORBIDDEN {
        assert!(!all.contains(f), "Cargo.lock has {f}");
    }
    let lock = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.lock"),
    )
    .unwrap();
    for f in FORBIDDEN {
        assert!(
            !lock.contains(&format!("name = \"{f}\"")),
            "Cargo.lock has {f}"
        );
    }
    // What flate2 links, by name: its pure-Rust backend and checksum.
    let flate2: Vec<&Value> = v["resolve"]["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| name_of[n["id"].as_str().unwrap()] == "flate2")
        .collect();
    assert_eq!(flate2.len(), 1, "flate2 is not exactly one package");
    let deps: BTreeSet<&str> = flate2[0]["deps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| name_of[d["pkg"].as_str().unwrap()].as_str())
        .collect();
    assert_eq!(
        deps,
        BTreeSet::from(["crc32fast", "miniz_oxide"]),
        "flate2 links more than its Rust backend"
    );
    let features: BTreeSet<&str> = flate2[0]["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    assert!(features.contains("rust_backend"), "{features:?}");
    for f in [
        "zlib",
        "zlib-ng",
        "zlib-ng-compat",
        "zlib-rs",
        "cloudflare_zlib",
        "any_c_zlib",
    ] {
        assert!(!features.contains(f), "flate2 feature {f} is on");
    }
}

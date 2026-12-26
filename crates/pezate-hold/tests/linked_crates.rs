// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What the root helper's binary is built from.
//!
//! The helper runs as root, so it links only the approval check, the
//! configuration reader, the plan model, the dpkg status reader, and the
//! rollback helper's crates (the tombstone, the accounts, the checked
//! opens, snapper's reading calls). The executor's crates, the AI client
//! and the setup proposal are never linked.
//!
//! The first test reads this crate's own Cargo.toml. The second asks cargo
//! for the resolved graph (`cargo metadata`, all features, every target)
//! and walks the normal and build dependencies, as the shipped binary is
//! built, so an indirect dependency is seen too.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// The executor's crates, and what only they bring in. None may be linked
/// by the helper, directly or not.
const MUST_NOT_LINK: &[&str] = &[
    "pezated-exec",
    "pezate-exec",
    "pezate-exec-host",
    "pezate-ipc",
    "pezate-auditlog",
    "pezate-ai-client",
    "pezate-setup-proposal",
    "pezate-healthcheck",
    "pezate-render",
];

#[test]
fn normal_dependencies_are_the_small_list() {
    let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let manifest: toml::Table = toml::from_str(&text).unwrap();
    let deps = manifest["dependencies"].as_table().unwrap();
    let names: Vec<&String> = deps.keys().collect();
    assert_eq!(
        names,
        [
            "pezate-approval",
            "pezate-config",
            "pezate-pkgdb",
            "pezate-pkgver",
            "pezate-plan-input",
            "pezate-plan-model",
            "pezate-rollback",
            "pezate-rollback-core",
            "pezate-rollback-host",
            "pezate-safe-open",
            "rustix",
            "serde",
            "serde_json",
        ]
    );
    let features: Vec<&str> = deps["rustix"]["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    assert_eq!(features, ["std", "fs", "process"]);
    for section in ["build-dependencies", "target"] {
        assert!(!manifest.contains_key(section), "{section}");
    }
    // The executor's crates may be dev-dependencies, never more.
    let dev = manifest["dev-dependencies"].as_table().unwrap();
    for name in MUST_NOT_LINK {
        assert!(!deps.contains_key(*name), "{name}");
        if dev.contains_key(*name) {
            assert!(dev[*name].get("features").is_none(), "{name}");
        }
    }
}

/// The resolved graph: package id to (name, ids of its normal and build
/// dependencies).
fn graph() -> BTreeMap<String, (String, Vec<String>)> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--all-features",
            "--locked",
            // From Cargo.lock and the local registry cache; never the
            // network.
            "--offline",
        ])
        .arg("--manifest-path")
        .arg(&manifest)
        .output()
        .expect("run cargo metadata");
    assert!(
        out.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).expect("cargo metadata JSON");
    let mut name_of = BTreeMap::new();
    for p in v["packages"].as_array().expect("packages") {
        let id = p["id"].as_str().expect("package id").to_string();
        let name = p["name"].as_str().expect("package name").to_string();
        name_of.insert(id, name);
    }
    let mut nodes = BTreeMap::new();
    for n in v["resolve"]["nodes"].as_array().expect("resolve nodes") {
        let id = n["id"].as_str().expect("node id").to_string();
        let mut deps = Vec::new();
        for d in n["deps"].as_array().expect("node deps") {
            // `kind` is null for a normal dependency, "build" or "dev"
            // otherwise; any target counts. A dev-dependency is only in
            // the tests.
            let linked = d["dep_kinds"]
                .as_array()
                .expect("dep_kinds")
                .iter()
                .any(|k| k["kind"].is_null() || k["kind"] == "build");
            if linked {
                deps.push(d["pkg"].as_str().expect("dep pkg").to_string());
            }
        }
        nodes.insert(id.clone(), (name_of[&id].clone(), deps));
    }
    nodes
}

/// The names of every crate `name` links, directly or not.
fn links(nodes: &BTreeMap<String, (String, Vec<String>)>, name: &str) -> BTreeSet<String> {
    let start: Vec<&String> = nodes
        .iter()
        .filter(|(_, (n, _))| n == name)
        .map(|(id, _)| id)
        .collect();
    assert_eq!(start.len(), 1, "{name} is not exactly one package");
    let mut seen = BTreeSet::new();
    let mut todo = start;
    let mut out = BTreeSet::new();
    while let Some(id) = todo.pop() {
        for dep in &nodes[id].1 {
            if seen.insert(dep.clone()) {
                out.insert(nodes[dep].0.clone());
                todo.push(dep);
            }
        }
    }
    out
}

#[test]
fn the_helper_binary_does_not_link_the_executor_or_the_ai() {
    let nodes = graph();
    let names: BTreeSet<&String> = nodes.values().map(|(n, _)| n).collect();
    let linked = links(&nodes, "pezate-hold");
    // The walk sees real edges, direct and indirect.
    for dep in [
        "pezate-approval",
        "pezate-rollback",
        "pezate-rollback-core",
        "pezate-rollback-host",
        "pezate-config",
        "pezate-plan-model",
        "pezate-safe-open",
        "ssh-key",
        "dbus",
    ] {
        assert!(linked.contains(dep), "pezate-hold should link {dep}");
    }
    let mut bad = Vec::new();
    for name in MUST_NOT_LINK {
        // The names are real, so a renamed crate cannot pass quietly.
        assert!(
            names.contains(&name.to_string()),
            "{name} is not in the graph"
        );
        if linked.contains(*name) {
            bad.push(*name);
        }
    }
    assert!(bad.is_empty(), "the root helper links {bad:?}");
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! What the diff-backup helper's binary is built from.
//!
//! The helper runs as root, so it links none of the executor's crates
//! (its logic, its host side, its IPC and what only they bring in), the
//! AI client or the setup proposal: the same list the hold helper keeps,
//! with no exception. What it shares with the executor (the resolution,
//! its hash, the boot tables) and with the hold helper (the approvers'
//! keys) comes from `pezate-plan-input`.
//!
//! The graph is cargo's resolved one (`cargo metadata`, all features,
//! offline and locked), walked over the normal and build dependencies of
//! every target, so an indirect dependency is seen too.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// None may be linked by the helper, directly or not.
const MUST_NOT_LINK: &[&str] = &[
    "pezated-exec",
    "pezate-exec",
    "pezate-exec-host",
    "pezate-ipc",
    "pezate-hold",
    "pezate-auditlog",
    "pezate-ai-client",
    "pezate-setup-proposal",
    "pezate-healthcheck",
    "pezate-render",
];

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
        name_of.insert(id, p["name"].as_str().expect("name").to_string());
    }
    let mut nodes = BTreeMap::new();
    for n in v["resolve"]["nodes"].as_array().expect("resolve nodes") {
        let id = n["id"].as_str().expect("node id").to_string();
        let mut deps = Vec::new();
        for d in n["deps"].as_array().expect("node deps") {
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
    let linked = links(&nodes, "pezate-diffbackup");
    // The walk sees real edges, direct and indirect.
    for dep in [
        "pezate-plan-input",
        "pezate-approval",
        "pezate-apt-index",
        "pezate-rollback-host",
        "pezate-plan-model",
        "ssh-key",
        "sha2",
    ] {
        assert!(linked.contains(dep), "pezate-diffbackup should link {dep}");
    }
    let mut bad = Vec::new();
    for name in MUST_NOT_LINK {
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

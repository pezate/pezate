// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The programs that run as root never link the paging state of a review.
//!
//! A confirmation has two sides. The types and the frames
//! (`pezate-review`) are small and may be linked by the side that decides,
//! which for the setup is this crate, running as root. The paging state
//! (`pezate-review-read`) belongs to the side that draws and is never
//! linked into a root program: it is two crates, not one crate with a
//! feature, so that this test can tell them apart by name.
//!
//! The test asks cargo for the resolved graph (`cargo metadata`, all
//! features, every target) and walks the normal and build dependencies,
//! as the shipped binaries are built, so an indirect dependency is seen
//! too. It needs no extra dependency: `serde_json` is already a
//! dependency of this crate.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// The paging state.
const READ: &str = "pezate-review-read";
/// The types and the frames.
const REVIEW: &str = "pezate-review";

/// The crates of the programs that run as root, and the executor's.
///
/// `pezate-rollback-host` is not a program: it is the library of host
/// facts that the root helpers and the executor share, named here so
/// that a dependency added to it is seen at its source.
///
/// `pezate-healthcheck-launcher` is not in the list: it runs as the
/// unprivileged dynamic user of `pezate-healthcheck@.service` and refuses
/// to run as root.
const MUST_NOT_LINK_READ: &[&str] = &[
    "pezate-config-apply",
    "pezate-setup-root",
    "pezated-exec",
    "pezate-exec",
    "pezate-exec-host",
    "pezate-runner",
    "pezate-rollback",
    "pezate-rollback-host",
    "pezate-hold",
    "pezate-diffbackup",
    REVIEW,
];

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
fn no_root_program_links_the_paging_state_of_a_review() {
    let nodes = graph();
    // The name is real, so a renamed crate cannot pass quietly.
    assert!(nodes.values().any(|(n, _)| n == READ), "{READ} is gone");
    // The walk sees real edges, direct and indirect.
    let own = links(&nodes, "pezate-config-apply");
    for dep in ["pezate-config", "pezate-config-diff", "pezate-render"] {
        assert!(own.contains(dep), "pezate-config-apply should link {dep}");
    }
    let mut bad = Vec::new();
    for name in MUST_NOT_LINK_READ {
        if links(&nodes, name).contains(READ) {
            bad.push(*name);
        }
    }
    assert!(bad.is_empty(), "{bad:?} link {READ}");
}

/// What a root program takes in with the types and the frames is only
/// the escaping crate, which links nothing; and the paging state adds
/// nothing beyond those two.
#[test]
fn the_types_and_frames_of_a_review_link_only_the_escaping_crate() {
    let nodes = graph();
    let names = |s: BTreeSet<String>| -> Vec<String> { s.into_iter().collect() };
    assert_eq!(names(links(&nodes, REVIEW)), ["pezate-render"]);
    assert_eq!(names(links(&nodes, "pezate-render")), [] as [&str; 0]);
    assert_eq!(names(links(&nodes, READ)), ["pezate-render", REVIEW]);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Only the crates that speak HTTPS link OpenSSL.
//!
//! OpenSSL is a large C library. It belongs in the few programs that make
//! HTTPS requests (the notifier, the fetcher, the health check launcher and
//! the planner's model backend), and nowhere else: not in the executor, the
//! root helpers or the tools beside them, where it would only widen what
//! runs with privileges. This test asks cargo for the resolved dependency
//! graph (`cargo metadata`, all features, every target), walks the normal
//! and build dependencies of every workspace member, and fails if a member
//! outside the allow list reaches `openssl` or `openssl-sys`, directly or
//! through another crate. Depending on an allowed crate counts too: a crate
//! that links the notifier links OpenSSL and must be on the list.
//!
//! Dev-dependencies are not followed: they are only in test builds, never
//! in the installed programs. It needs no extra dependency: `serde_json` is
//! already a dependency of pezated-plan.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// The crates that link OpenSSL.
const OPENSSL: &[&str] = &["openssl", "openssl-sys"];

/// The workspace members that may link OpenSSL.
const ALLOWED: &[&str] = &[
    "pezate-notify",
    "pezate-fetch",
    "pezate-healthcheck-launcher",
    "pezated-plan",
    // The AI part of the first-time setup (unprivileged, pezate-setup):
    // it calls the model the person chose.
    "pezate-setup-ai",
];

/// The resolved graph: package id to (name, ids of its normal and build
/// dependencies), and the workspace member names.
struct Graph {
    nodes: BTreeMap<String, (String, Vec<String>)>,
    members: BTreeSet<String>,
}

fn graph() -> Graph {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let out = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--all-features",
            "--locked",
            // The graph comes from Cargo.lock and the local registry
            // cache; the test never reaches the network.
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
    let members = v["workspace_members"]
        .as_array()
        .expect("workspace_members")
        .iter()
        .map(|id| name_of[id.as_str().expect("member id")].clone())
        .collect();

    let mut nodes = BTreeMap::new();
    for n in v["resolve"]["nodes"].as_array().expect("resolve nodes") {
        let id = n["id"].as_str().expect("node id").to_string();
        let mut deps = Vec::new();
        for d in n["deps"].as_array().expect("node deps") {
            // `kind` is null for a normal dependency, "build" or "dev"
            // otherwise; any target counts.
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
    Graph { nodes, members }
}

impl Graph {
    /// The shortest chain of crate names from `from` to the first crate
    /// named in `to`, or `None` when `from` reaches none of them.
    fn path_to(&self, from: &str, to: &[&str]) -> Option<Vec<String>> {
        let start: Vec<String> = self
            .nodes
            .iter()
            .filter(|(_, (n, _))| n == from)
            .map(|(id, _)| id.clone())
            .collect();
        assert_eq!(start.len(), 1, "{from} is not exactly one package");
        let mut prev: BTreeMap<String, String> = BTreeMap::new();
        let mut seen: BTreeSet<String> = start.iter().cloned().collect();
        let mut queue = VecDeque::from(start);
        while let Some(id) = queue.pop_front() {
            for dep in &self.nodes[&id].1 {
                if !seen.insert(dep.clone()) {
                    continue;
                }
                prev.insert(dep.clone(), id.clone());
                if to.contains(&self.nodes[dep].0.as_str()) {
                    let mut chain = vec![self.nodes[dep].0.clone()];
                    let mut at = dep.clone();
                    while let Some(p) = prev.get(&at) {
                        chain.push(self.nodes[p].0.clone());
                        at = p.clone();
                    }
                    chain.reverse();
                    return Some(chain);
                }
                queue.push_back(dep.clone());
            }
        }
        None
    }
}

#[test]
fn only_the_allowed_crates_link_openssl() {
    let g = graph();
    // The names are real, so a renamed crate cannot make this pass quietly.
    for name in ALLOWED {
        assert!(g.members.contains(*name), "{name} is not in the workspace");
    }
    let mut bad = Vec::new();
    for name in &g.members {
        if ALLOWED.contains(&name.as_str()) {
            continue;
        }
        if let Some(chain) = g.path_to(name, OPENSSL) {
            bad.push(chain.join(" -> "));
        }
    }
    assert!(
        bad.is_empty(),
        "only {ALLOWED:?} may link OpenSSL through normal or build \
         dependencies; these crates reach it: {bad:?}"
    );
}

/// The walk sees real edges: the planner links OpenSSL (its model backend
/// is an HTTPS client), so a walk that followed nothing would fail here
/// instead of letting the check above pass.
#[test]
fn the_walk_finds_openssl_in_the_planner() {
    let g = graph();
    let chain = g
        .path_to("pezated-plan", OPENSSL)
        .expect("pezated-plan should link openssl");
    assert_eq!(chain.first().map(String::as_str), Some("pezated-plan"));
    // The chain ends at one of the OpenSSL crates.
    assert!(OPENSSL.contains(&chain.last().expect("non-empty chain").as_str()));
    // At least one member outside the list was walked and found clean.
    assert!(g.members.contains("pezated-exec"));
    assert_eq!(g.path_to("pezated-exec", OPENSSL), None);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor side never links the Level-B parser.
//!
//! The parser reads text an AI wrote. Only the planner, the CLI and the
//! auditor run it; the executor, the runner and the root helpers only
//! compare hashes. This test asks cargo for the
//! resolved dependency graph (`cargo metadata`, all features, every
//! target) and walks the normal and build dependencies of each crate below:
//! none may reach `pezate-l3-parse`, directly or through another crate.
//!
//! It lives here because pezated-exec is the root process that most needs
//! the rule, and its tests already check what the executor is built from
//! (`tests/packaging.rs`). The check itself covers every listed crate, not
//! only this one. It needs no extra dependency: `serde_json` is already a
//! dependency of pezated-exec.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

const PARSER: &str = "pezate-l3-parse";

/// The crates that must not link the parser. The runner checks hashes
/// itself and never parses a script.
const MUST_NOT_LINK: &[&str] = &[
    "pezated-exec",
    "pezate-exec",
    "pezate-exec-host",
    "pezate-rollback",
    "pezate-rollback-core",
    "pezate-rollback-host",
    "pezate-runner",
    "pezate-approval",
    "pezate-ipc",
    // The other crates that must not link it: they run as root or beside
    // the executor.
    "pezate-healthcheck",
    "pezate-notify",
    "pezated-collect",
    "pezate-config-apply",
];

/// The resolved graph: package id to (name, ids of its normal and build
/// dependencies), and the workspace package names.
struct Graph {
    nodes: BTreeMap<String, (String, Vec<String>)>,
    names: BTreeSet<String>,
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
    let names = v["workspace_members"]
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
            // otherwise; any target counts. Dev-dependencies are only in
            // tests, never in the installed programs.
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
    Graph { nodes, names }
}

impl Graph {
    /// The names of every crate `name` links, directly or not.
    fn links(&self, name: &str) -> BTreeSet<String> {
        let start: Vec<&String> = self
            .nodes
            .iter()
            .filter(|(_, (n, _))| n == name)
            .map(|(id, _)| id)
            .collect();
        assert_eq!(start.len(), 1, "{name} is not exactly one package");
        let mut seen = BTreeSet::new();
        let mut todo: Vec<&String> = start;
        let mut out = BTreeSet::new();
        while let Some(id) = todo.pop() {
            for dep in &self.nodes[id].1 {
                if seen.insert(dep.clone()) {
                    out.insert(self.nodes[dep].0.clone());
                    todo.push(dep);
                }
            }
        }
        out
    }

    /// A path of crate names from `from` to `to`, for the failure message.
    fn path(&self, from: &str, to: &str) -> Vec<String> {
        let mut prev: BTreeMap<String, String> = BTreeMap::new();
        let start: Vec<String> = self
            .nodes
            .iter()
            .filter(|(_, (n, _))| n == from)
            .map(|(id, _)| id.clone())
            .collect();
        let mut queue = std::collections::VecDeque::from(start.clone());
        let mut seen: BTreeSet<String> = start.into_iter().collect();
        while let Some(id) = queue.pop_front() {
            if self.nodes[&id].0 == to {
                let mut chain = vec![self.nodes[&id].0.clone()];
                let mut at = id;
                while let Some(p) = prev.get(&at) {
                    chain.push(self.nodes[p].0.clone());
                    at = p.clone();
                }
                chain.reverse();
                return chain;
            }
            for dep in &self.nodes[&id].1 {
                if seen.insert(dep.clone()) {
                    prev.insert(dep.clone(), id.clone());
                    queue.push_back(dep.clone());
                }
            }
        }
        Vec::new()
    }
}

#[test]
fn executor_side_does_not_link_the_l3_parser() {
    let g = graph();
    // The names are real, so a renamed crate cannot make this pass quietly.
    assert!(g.names.contains(PARSER), "{PARSER} is not in the workspace");
    let mut bad = Vec::new();
    for name in MUST_NOT_LINK {
        assert!(g.names.contains(*name), "{name} is not in the workspace");
        if g.links(name).contains(PARSER) {
            bad.push(g.path(name, PARSER).join(" -> "));
        }
    }
    assert!(
        bad.is_empty(),
        "these crates must not link {PARSER} (they only compare hashes; \
         architecture section 12.5): {bad:?}"
    );
}

/// The walk sees real edges: the executor links the procedure model and
/// its library, and the parser links its one workspace dependency.
#[test]
fn the_walk_follows_dependencies() {
    let g = graph();
    let exec = g.links("pezated-exec");
    for dep in ["pezate-exec", "pezate-plan-model", "pezate-pkgver", "serde"] {
        assert!(exec.contains(dep), "pezated-exec should link {dep}");
    }
    let parser = g.links(PARSER);
    assert!(parser.contains("pezate-unit-policy"));
    // A dev-dependency is not followed: the parser's tests use the
    // procedure model, the parser itself does not.
    assert!(
        !parser.contains("pezate-plan-model"),
        "a dev-dependency was followed"
    );
    assert_eq!(
        g.path("pezated-exec", "pezate-pkgver")
            .first()
            .map(String::as_str),
        Some("pezated-exec")
    );
}

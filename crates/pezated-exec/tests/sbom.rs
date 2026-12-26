// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! packaging/sbom.py, the SPDX 2.3 SBOM of the release .deb, run on a
//! small made-up `cargo metadata` output and Cargo.lock: which crates it
//! lists, what it says about each, that it is reproducible and that it
//! needs SOURCE_DATE_EPOCH, the license of the .deb and the check of
//! the declared licenses against packaging/about.toml. Also where the
//! release workflow runs it.
//! Skipped (with a message) when python3 is not installed.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

const RELEASE_YML: &str = include_str!("../../../.github/workflows/release.yml");

const REG: &str = "registry+https://github.com/rust-lang/crates.io-index";
const DEB: &str = "pezate_1.2.3-1.ubuntu24.04.1_amd64.deb";
const DEB_VERSION: &str = "1.2.3-1~ubuntu24.04.1";
const DEB_SHA: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
const SUM_REGDEP: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const SUM_REGTRANS: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const SUM_LINUX: &str = "3333333333333333333333333333333333333333333333333333333333333333";

fn reg_id(name: &str, version: &str) -> String {
    format!("{REG}#{name}@{version}")
}

fn path_id(name: &str) -> String {
    format!("path+file:///work/src/{name}#0.1.0")
}

fn package(
    id: &str,
    name: &str,
    version: &str,
    source: Option<&str>,
    license: Option<&str>,
    bin: bool,
) -> Value {
    let kind = if bin { "bin" } else { "lib" };
    json!({
        "id": id,
        "name": name,
        "version": version,
        "source": source,
        "license": license,
        "manifest_path": format!("/work/src/{name}/Cargo.toml"),
        "targets": [{"kind": [kind], "name": name}],
    })
}

/// One resolve edge: (package id, [(kind, target)]).
fn dep(pkg: &str, kinds: &[(Option<&str>, Option<&str>)]) -> Value {
    let kinds: Vec<Value> = kinds
        .iter()
        .map(|(k, t)| json!({"kind": k, "target": t}))
        .collect();
    json!({"name": "x", "pkg": pkg, "dep_kinds": kinds})
}

/// Two workspace crates (the binary `app` and the library `corelib`),
/// a registry crate with a transitive one, a dev, a build, a
/// Windows-only, a Linux-only and a custom-cfg dependency.
fn metadata() -> Value {
    let app = path_id("app");
    let corelib = path_id("corelib");
    let tools = path_id("tools");
    let regdep = reg_id("regdep", "1.0.0");
    let regtrans = reg_id("regtrans", "0.4.0");
    let devdep = reg_id("devdep", "2.0.0");
    let builddep = reg_id("builddep", "3.0.0");
    let buildtrans = reg_id("buildtrans", "3.1.0");
    let winonly = reg_id("winonly", "0.5.0");
    let linuxonly = reg_id("linuxonly", "0.6.0");
    let custom = reg_id("customcfg", "0.7.0");
    let normal = [(None, None)];
    json!({
        "version": 1,
        "workspace_root": "/work/src",
        "workspace_members": [app, corelib, tools],
        "packages": [
            package(&app, "app", "0.1.0", None, Some("Apache-2.0"), true),
            package(&corelib, "corelib", "0.1.0", None, Some("Apache-2.0"), false),
            // A library member no binary depends on: not shipped.
            package(&tools, "tools", "0.1.0", None, Some("Apache-2.0"), false),
            package(&regdep, "regdep", "1.0.0", Some(REG), Some("MIT/Apache-2.0"), false),
            package(&regtrans, "regtrans", "0.4.0", Some(REG), None, false),
            package(&devdep, "devdep", "2.0.0", Some(REG), Some("MIT"), false),
            package(&builddep, "builddep", "3.0.0", Some(REG), Some("MIT"), false),
            package(&buildtrans, "buildtrans", "3.1.0", Some(REG), Some("MIT"), false),
            package(&winonly, "winonly", "0.5.0", Some(REG), Some("MIT"), false),
            package(&linuxonly, "linuxonly", "0.6.0", Some(REG), Some("ISC"), false),
            package(&custom, "customcfg", "0.7.0", Some(REG), Some("MIT"), false),
        ],
        "resolve": {
            "root": null,
            "nodes": [
                {"id": app, "deps": [
                    dep(&corelib, &normal),
                    dep(&regdep, &normal),
                    dep(&devdep, &[(Some("dev"), None)]),
                ]},
                {"id": corelib, "deps": [
                    dep(&builddep, &[(Some("build"), None)]),
                    dep(&custom, &[(None, Some("cfg(some_custom_flag)"))]),
                ]},
                {"id": tools, "deps": [dep(&regtrans, &normal)]},
                {"id": regdep, "deps": [
                    dep(&regtrans, &normal),
                    dep(&winonly, &[(None, Some("cfg(windows)"))]),
                    dep(&linuxonly, &[(None, Some(r#"cfg(all(unix, target_os = "linux", not(target_arch = "x86")))"#))]),
                ]},
                {"id": regtrans, "deps": []},
                {"id": devdep, "deps": []},
                {"id": builddep, "deps": [dep(&buildtrans, &normal)]},
                {"id": buildtrans, "deps": []},
                {"id": winonly, "deps": []},
                {"id": linuxonly, "deps": []},
                {"id": custom, "deps": []},
            ],
        },
    })
}

/// The metadata with the license of the package `name` replaced.
fn with_license(name: &str, license: Option<&str>) -> Value {
    let mut meta = metadata();
    let p = meta["packages"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|p| p["name"] == name)
        .unwrap();
    p["license"] = json!(license);
    meta
}

fn lock() -> String {
    let mut s = String::from("version = 4\n");
    for (name, version, sum) in [
        ("regdep", "1.0.0", SUM_REGDEP),
        ("regtrans", "0.4.0", SUM_REGTRANS),
        ("linuxonly", "0.6.0", SUM_LINUX),
        ("customcfg", "0.7.0", SUM_LINUX),
        ("devdep", "2.0.0", SUM_LINUX),
        ("builddep", "3.0.0", SUM_LINUX),
        ("buildtrans", "3.1.0", SUM_LINUX),
        ("winonly", "0.5.0", SUM_LINUX),
    ] {
        s.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\nsource = \"{REG}\"\nchecksum = \"{sum}\"\n"
        ));
    }
    for name in ["app", "corelib", "tools"] {
        s.push_str(&format!(
            "\n[[package]]\nname = \"{name}\"\nversion = \"0.1.0\"\n"
        ));
    }
    s
}

fn have_python() -> bool {
    let ok = Command::new("python3")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("skipped: python3 is not installed, packaging/sbom.py cannot run");
    }
    ok
}

/// A private scratch directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        Scratch::with_meta(name, &metadata())
    }

    fn with_meta(name: &str, meta: &Value) -> Scratch {
        let dir = std::env::temp_dir().join(format!("pezate-sbom-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("metadata.json"), meta.to_string()).unwrap();
        std::fs::write(dir.join("Cargo.lock"), lock()).unwrap();
        Scratch(dir)
    }

    /// Runs sbom.py; returns (exit code, stderr, output bytes if any).
    fn run(&self, out: &str, epoch: Option<&str>) -> (Option<i32>, String, Option<Vec<u8>>) {
        self.run_deb(out, epoch, DEB, DEB_VERSION)
    }

    /// Runs sbom.py with the given .deb file name and Debian version.
    fn run_deb(
        &self,
        out: &str,
        epoch: Option<&str>,
        deb: &str,
        deb_version: &str,
    ) -> (Option<i32>, String, Option<Vec<u8>>) {
        let packaging = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging");
        let script = packaging.join("sbom.py");
        let output = self.0.join(out);
        let mut cmd = Command::new("python3");
        cmd.arg("-I")
            .arg(&script)
            .arg("--metadata")
            .arg(self.0.join("metadata.json"))
            .arg("--lock")
            .arg(self.0.join("Cargo.lock"))
            .args([
                "--deb-name",
                deb,
                "--deb-version",
                deb_version,
                "--deb-sha256",
                DEB_SHA,
                "--version",
                "1.2.3",
            ])
            .arg("--about")
            .arg(packaging.join("about.toml"))
            .arg("--output")
            .arg(&output)
            .env_remove("SOURCE_DATE_EPOCH");
        if let Some(e) = epoch {
            cmd.env("SOURCE_DATE_EPOCH", e);
        }
        let o = cmd.output().unwrap();
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
            std::fs::read(&output).ok(),
        )
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn find<'a>(doc: &'a Value, name: &str) -> Option<&'a Value> {
    doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == name && p["SPDXID"] != "SPDXRef-Package-deb")
}

fn rels(doc: &Value) -> BTreeSet<(String, String, String)> {
    doc["relationships"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["spdxElementId"].as_str().unwrap().to_string(),
                r["relationshipType"].as_str().unwrap().to_string(),
                r["relatedSpdxElement"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[test]
fn sbom_lists_the_linked_crates_only() {
    if !have_python() {
        return;
    }
    let s = Scratch::new("list");
    let (code, err, out) = s.run("a.spdx.json", Some("1700000000"));
    assert_eq!(code, Some(0), "{err}");
    let bytes = out.unwrap();
    assert!(bytes.ends_with(b"}\n"));
    assert!(bytes.is_ascii());
    let doc: Value = serde_json::from_slice(&bytes).unwrap();

    assert_eq!(doc["spdxVersion"], "SPDX-2.3");
    assert_eq!(doc["dataLicense"], "CC0-1.0");
    assert_eq!(doc["SPDXID"], "SPDXRef-DOCUMENT");
    assert_eq!(doc["name"], "pezate-1.2.3");
    assert_eq!(
        doc["documentNamespace"],
        format!("https://github.com/pezate/pezate/spdx/1.2.3-{DEB_SHA}")
    );
    assert_eq!(doc["creationInfo"]["created"], "2023-11-14T22:13:20Z");
    assert_eq!(
        doc["creationInfo"]["creators"],
        json!(["Tool: pezate-sbom"])
    );

    let names: BTreeSet<&str> = doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["SPDXID"] != "SPDXRef-Package-deb")
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        BTreeSet::from(["app", "corelib", "customcfg", "linuxonly", "regdep", "regtrans"]),
        "dev, build-only (and what only they pull in), Windows-only and unreached members are left out"
    );

    // The .deb.
    let deb = doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["SPDXID"] == "SPDXRef-Package-deb")
        .unwrap();
    assert_eq!(deb["packageFileName"], DEB);
    assert_eq!(deb["versionInfo"], "1.2.3-1~ubuntu24.04.1");
    assert_eq!(deb["licenseDeclared"], "Apache-2.0");
    assert_eq!(
        deb["checksums"],
        json!([{"algorithm": "SHA256", "checksumValue": DEB_SHA}])
    );
    assert_eq!(deb["supplier"], "NOASSERTION");

    // Registry crates: download URL, purl, the SHA256 of Cargo.lock.
    for (name, version, sum) in [
        ("regdep", "1.0.0", SUM_REGDEP),
        ("regtrans", "0.4.0", SUM_REGTRANS),
        ("linuxonly", "0.6.0", SUM_LINUX),
    ] {
        let p = find(&doc, name).unwrap();
        assert_eq!(p["versionInfo"], version);
        assert_eq!(
            p["downloadLocation"],
            format!("https://crates.io/api/v1/crates/{name}/{version}/download")
        );
        assert_eq!(
            p["checksums"],
            json!([{"algorithm": "SHA256", "checksumValue": sum}])
        );
        assert_eq!(
            p["externalRefs"],
            json!([{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": format!("pkg:cargo/{name}@{version}"),
            }])
        );
        assert!(p.get("comment").is_none(), "{name}");
    }
    assert_eq!(
        find(&doc, "regdep").unwrap()["licenseDeclared"],
        "MIT OR Apache-2.0"
    );
    assert_eq!(
        find(&doc, "regtrans").unwrap()["licenseDeclared"],
        "NOASSERTION"
    );
    assert_eq!(find(&doc, "linuxonly").unwrap()["licenseDeclared"], "ISC");
    // A condition the script cannot evaluate keeps the crate, and says so.
    let custom = find(&doc, "customcfg").unwrap();
    assert!(custom["comment"]
        .as_str()
        .unwrap()
        .contains("could not be evaluated"));

    // Path crates: not located, no purl, no checksum.
    for name in ["app", "corelib"] {
        let p = find(&doc, name).unwrap();
        assert_eq!(p["downloadLocation"], "NOASSERTION");
        assert!(p.get("externalRefs").is_none());
        assert!(p.get("checksums").is_none());
        assert_eq!(p["licenseDeclared"], "Apache-2.0");
    }
    let text = String::from_utf8(bytes).unwrap();
    assert!(!text.contains("/work/"), "a host path in the SBOM");
    assert!(!text.contains("file://"));

    let id = |n: &str| {
        find(&doc, n).unwrap()["SPDXID"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let r = |a: &str, t: &str, b: &str| (a.to_string(), t.to_string(), b.to_string());
    let expected = BTreeSet::from([
        r("SPDXRef-DOCUMENT", "DESCRIBES", "SPDXRef-Package-deb"),
        r("SPDXRef-Package-deb", "CONTAINS", &id("app")),
        r(&id("app"), "DEPENDS_ON", &id("corelib")),
        r(&id("app"), "DEPENDS_ON", &id("regdep")),
        r(&id("corelib"), "DEPENDS_ON", &id("customcfg")),
        r(&id("regdep"), "DEPENDS_ON", &id("regtrans")),
        r(&id("regdep"), "DEPENDS_ON", &id("linuxonly")),
    ]);
    assert_eq!(rels(&doc), expected);
}

#[test]
fn sbom_is_reproducible_and_needs_source_date_epoch() {
    if !have_python() {
        return;
    }
    let s = Scratch::new("repro");
    let (c1, e1, a) = s.run("a.spdx.json", Some("1700000000"));
    let (c2, e2, b) = s.run("b.spdx.json", Some("1700000000"));
    assert_eq!((c1, c2), (Some(0), Some(0)), "{e1}{e2}");
    assert_eq!(a.unwrap(), b.unwrap(), "two runs differ");

    for epoch in [None, Some(""), Some("yesterday")] {
        let (code, err, out) = s.run("c.spdx.json", epoch);
        assert_eq!(code, Some(2), "{epoch:?}: {err}");
        assert!(err.contains("SOURCE_DATE_EPOCH"), "{epoch:?}: {err}");
        assert!(
            out.is_none(),
            "{epoch:?}: an output without SOURCE_DATE_EPOCH"
        );
    }
}

/// Lines of the release workflow without comments.
fn release_yml_code() -> String {
    RELEASE_YML
        .lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The SBOMs (one per package) are made after the two builds were
/// compared and before the files are staged, from offline cargo
/// metadata, and are staged next to their packages and listed in
/// SHA256SUMS.
#[test]
fn release_workflow_makes_the_sbom_between_compare_and_staging() {
    let text = release_yml_code();
    let pos = |needle: &str| -> usize {
        text.find(needle)
            .unwrap_or_else(|| panic!("release.yml: no {needle}"))
    };
    let metadata = pos(
        "cargo metadata --format-version 1 --locked --offline > \"$RUNNER_TEMP/metadata.json\"",
    );
    let sbom = pos("python3 -I packaging/sbom.py");
    let compare = pos("cmp \"$a\" \"$b\"");
    let staging = pos("mkdir \"$HOME/pezate-artifact\"");
    assert!(compare < metadata && metadata < sbom && sbom < staging);
    assert_eq!(text.matches("packaging/sbom.py").count(), 1);
    // Checked against the accepted licenses of about.toml.
    assert!(text.contains("--version \"${TAG#v}\" --about packaging/about.toml \\\n"));
    // Reproducible: the commit time, as for the .deb.
    assert!(text.contains(
        "SOURCE_DATE_EPOCH=$(git log -1 --format=%ct HEAD) python3 -I packaging/sbom.py"
    ));
    assert!(text.contains("--output \"$RUNNER_TEMP/sbom/$(basename \"$a\" .deb).spdx.json\""));
    // The asset file name, and the Debian version read from the package.
    assert!(text.contains(
        "--deb-name \"$(basename \"$a\")\" --deb-version \"$(dpkg-deb -f \"$a\" Version)\""
    ));
    // One per package, staged with it and listed in SHA256SUMS.
    assert!(text.contains("sbom=\"$(basename \"$a\" .deb).spdx.json\""));
    assert!(text.contains("cp \"$RUNNER_TEMP/sbom/$sbom\" \"$HOME/pezate-artifact/\""));
    assert!(text
        .contains("sha256sum -- pezate_*.deb pezate_*.spdx.json install_pezate.sh > SHA256SUMS"));
    assert!(text.contains("test \"$(ls -A | wc -l)\" -eq $((2 * count + 2))"));
    assert!(!text.contains("-eq 3"));
    // Nothing installed for it.
    assert!(!text.contains("pip"));
}

/// The .deb's license comes from the shipped workspace members only,
/// split into AND terms and deduplicated.
#[test]
fn deb_license_is_the_and_of_the_shipped_members() {
    if !have_python() {
        return;
    }
    let mut meta = with_license("corelib", Some("Apache-2.0 AND Unicode-3.0"));
    // `tools` is a member but not shipped: its license does not count.
    for p in meta["packages"].as_array_mut().unwrap() {
        if p["name"] == "tools" {
            p["license"] = json!("MIT");
        }
    }
    let s = Scratch::with_meta("deblic", &meta);
    let (code, err, out) = s.run("a.spdx.json", Some("0"));
    assert_eq!(code, Some(0), "{err}");
    let doc: Value = serde_json::from_slice(&out.unwrap()).unwrap();
    let deb = doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["SPDXID"] == "SPDXRef-Package-deb")
        .unwrap();
    assert_eq!(deb["licenseDeclared"], "Apache-2.0 AND Unicode-3.0");
    // Workspace crates keep their own declared license.
    assert_eq!(
        find(&doc, "corelib").unwrap()["licenseDeclared"],
        "Apache-2.0 AND Unicode-3.0"
    );
    assert_eq!(find(&doc, "app").unwrap()["licenseDeclared"], "Apache-2.0");
}

/// A shipped member offering a choice is one parenthesized term.
#[test]
fn deb_license_parenthesizes_a_member_with_or() {
    if !have_python() {
        return;
    }
    let s = Scratch::with_meta(
        "deblicor",
        &with_license("corelib", Some("MIT OR Apache-2.0")),
    );
    let (code, err, out) = s.run("a.spdx.json", Some("0"));
    assert_eq!(code, Some(0), "{err}");
    let doc: Value = serde_json::from_slice(&out.unwrap()).unwrap();
    let deb = doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["SPDXID"] == "SPDXRef-Package-deb")
        .unwrap();
    assert_eq!(deb["licenseDeclared"], "(MIT OR Apache-2.0) AND Apache-2.0");
}

#[test]
fn license_outside_about_toml_fails_naming_the_crate() {
    if !have_python() {
        return;
    }
    for (lic, ident) in [
        ("Artistic-2.0", "Artistic-2.0"),
        ("Artistic-2.0 OR (Apache-2.0 AND SSPL-1.0)", "SSPL-1.0"),
        ("MIT AND BSD-1-Clause", "BSD-1-Clause"),
        ("Artistic-2.0 OR SSPL-1.0", "Artistic-2.0 OR SSPL-1.0"),
        (
            "Apache-2.0 WITH Classpath-exception-2.0",
            "Classpath-exception-2.0",
        ),
    ] {
        let s = Scratch::with_meta("outside", &with_license("regdep", Some(lic)));
        let (code, err, out) = s.run("a.spdx.json", Some("0"));
        assert_eq!(code, Some(2), "{lic}: {err}");
        assert!(err.contains("regdep 1.0.0"), "{lic}: {err}");
        assert!(err.contains(ident), "{lic}: {err}");
        assert!(err.contains(&format!("'{lic}'")), "{lic}: {err}");
        assert!(err.contains("no alternative is fully in"), "{lic}: {err}");
        assert!(out.is_none(), "{lic}: an output");
    }
}

/// An OR is satisfied by any one alternative in the accepted list; the
/// SBOM still records the whole declared expression.
#[test]
fn or_passes_when_one_alternative_is_accepted() {
    if !have_python() {
        return;
    }
    for lic in [
        "MIT OR Apache-2.0 OR BSD-1-Clause",
        "(Artistic-2.0 OR MIT) AND Apache-2.0",
        "Apache-2.0 WITH Classpath-exception-2.0 OR MIT",
        "mit OR Artistic-2.0",
    ] {
        let s = Scratch::with_meta("orpass", &with_license("regdep", Some(lic)));
        let (code, err, out) = s.run("a.spdx.json", Some("0"));
        assert_eq!(code, Some(0), "{lic}: {err}");
        let doc: Value = serde_json::from_slice(&out.unwrap()).unwrap();
        assert_eq!(find(&doc, "regdep").unwrap()["licenseDeclared"], lic);
    }
}

#[test]
fn llvm_exception_passes() {
    if !have_python() {
        return;
    }
    let lic = "Apache-2.0 WITH LLVM-exception OR MIT";
    let s = Scratch::with_meta("llvm", &with_license("regdep", Some(lic)));
    let (code, err, out) = s.run("a.spdx.json", Some("0"));
    assert_eq!(code, Some(0), "{err}");
    let doc: Value = serde_json::from_slice(&out.unwrap()).unwrap();
    assert_eq!(find(&doc, "regdep").unwrap()["licenseDeclared"], lic);
}

#[test]
fn garbage_license_fails() {
    if !have_python() {
        return;
    }
    for lic in [
        "MIT, Apache-2.0",
        "Apache-2.0 AND",
        "(MIT OR Apache-2.0",
        "MIT Apache-2.0",
        "see LICENSE file",
    ] {
        let s = Scratch::with_meta("garbage", &with_license("regdep", Some(lic)));
        let (code, err, out) = s.run("a.spdx.json", Some("0"));
        assert_eq!(code, Some(2), "{lic}: {err}");
        assert!(err.contains("regdep 1.0.0"), "{lic}: {err}");
        assert!(out.is_none(), "{lic}: an output");
    }
}

/// The .deb file name is the release asset name: the Debian version with
/// each "~" written as ".", and only A-Z a-z 0-9 . _ - (GitHub renames
/// asset names with special characters). A name that keeps the "~", or
/// that does not match the version, fails with no output.
#[test]
fn deb_name_must_be_the_asset_name_of_the_version() {
    if !have_python() {
        return;
    }
    let s = Scratch::new("debname");
    for (deb, version) in [
        ("pezate_1.2.3-1~ubuntu24.04.1_amd64.deb", DEB_VERSION),
        ("pezate_1.2.3-1.ubuntu24.04.2_amd64.deb", DEB_VERSION),
        ("pezate_1.2.3-1+b1_amd64.deb", "1.2.3-1+b1"),
        ("pezate_1.2.3-1.ubuntu24.04.1_amd64.deb", "1.2.3 1"),
    ] {
        let (code, err, out) = s.run_deb("a.spdx.json", Some("0"), deb, version);
        assert_eq!(code, Some(2), "{deb} {version}: {err}");
        assert!(err.starts_with("sbom.py: "), "{deb} {version}: {err}");
        assert!(out.is_none(), "{deb} {version}");
    }
    let (code, err, out) = s.run("a.spdx.json", Some("0"));
    assert_eq!(code, Some(0), "{err}");
    let doc: Value = serde_json::from_slice(&out.unwrap()).unwrap();
    let deb = doc["packages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["SPDXID"] == "SPDXRef-Package-deb")
        .unwrap();
    assert_eq!(deb["packageFileName"], DEB);
    assert_eq!(deb["versionInfo"], DEB_VERSION);
}

/// regtrans declares no license in the fixture.
#[test]
fn noassertion_is_named_on_stderr() {
    if !have_python() {
        return;
    }
    let s = Scratch::new("noassert");
    let (code, err, out) = s.run("a.spdx.json", Some("0"));
    assert_eq!(code, Some(0), "{err}");
    assert!(out.is_some());
    let lines: Vec<&str> = err
        .lines()
        .filter(|l| l.contains("no license declared"))
        .collect();
    assert_eq!(
        lines,
        ["sbom.py: no license declared: regtrans 0.4.0; see THIRD_PARTY_NOTICES"],
        "{err}"
    );
}

/// Fails when this test binary was built from another checkout that
/// shared the target directory: cargo judges freshness by file times, so
/// it can run a binary built elsewhere, which then reads that checkout's
/// files (or none, once it is removed).
#[test]
fn test_binary_was_built_from_this_checkout() {
    if let Ok(now) = std::env::var("CARGO_MANIFEST_DIR") {
        assert_eq!(
            now,
            env!("CARGO_MANIFEST_DIR"),
            "stale test binary from another checkout; rebuild with a target directory of its own"
        );
    }
}

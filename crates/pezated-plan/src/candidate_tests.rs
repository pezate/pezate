// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

// Synthetic facts and lists only: no test reads the host's
// /var/lib/apt/lists. Expected orderings were worked out from Debian
// Policy 5.6.12, not taken from another tool's tests.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_pkgver::Format;
use serde_json::{json, Value};

use super::*;
use crate::apt_lists::tests::{inrelease, phased_stanza, put, stanza, uid_of, RELEASE};
use crate::tests::{facts, good_with, run_with, temp_dir, GOOD, MODEL};
use crate::{build_request, gather, AdvisoryFile, Header, Planned};

fn known(v: &str) -> AptNewest {
    AptNewest::Known(v.to_string())
}

/// The test facts (libssl3, nginx and openssl are affected) with what
/// the apt lists say about each package.
fn facts_newest(set: &[(&str, AptNewest)]) -> Facts {
    let mut f = facts();
    for (name, newest) in set {
        let a = f
            .advisories
            .iter_mut()
            .find(|a| a.package == *name)
            .unwrap();
        a.apt_newest = newest.clone();
    }
    f
}

fn accepted(f: &Facts, text: &str) -> Planned {
    run_with(f, text, 1200, 340).unwrap()
}

fn target(p: &Planned, step: usize) -> &str {
    match &p.procedure.steps[step] {
        Step::Package(pk) => pk.to.as_deref().unwrap(),
        other => panic!("step {step} is not a package step: {other:?}"),
    }
}

fn plan_text(p: &Planned) -> &str {
    std::str::from_utf8(&p.bytes).unwrap()
}

fn not_planned(p: &Planned) -> Vec<&str> {
    p.procedure
        .affected_not_planned
        .iter()
        .flat_map(|n| n.packages.iter().map(|x| x.name.as_str()))
        .collect()
}

/// The good answer upgrades libssl3 (step 1) and openssl (step 2) to
/// 3.0.15-1~deb12u2 and nginx (step 3) to 1.22.1-9+deb12u1, the fixed
/// versions.
#[test]
fn a_newer_version_in_the_lists_replaces_the_one_the_model_wrote() {
    let f = facts_newest(&[("nginx", known("1.22.1-9+deb12u3"))]);
    let p = accepted(&f, GOOD);
    assert_eq!(target(&p, 3), "1.22.1-9+deb12u3");
    assert_eq!(
        p.procedure.to_replaced,
        [ToReplaced {
            step: 3,
            proposed: "1.22.1-9+deb12u1".into(),
            used: "1.22.1-9+deb12u3".into(),
        }]
    );
    // In the bytes that are hashed, signed and shown.
    assert!(
        plan_text(&p).contains(
            "\"to_replaced\":[{\"proposed\":\"1.22.1-9+deb12u1\",\"step\":3,\
             \"used\":\"1.22.1-9+deb12u3\"}]"
        ),
        "{}",
        plan_text(&p)
    );
    assert_eq!(pezate_plan_model::parse(&p.bytes).unwrap(), p.procedure);
    // The other steps keep what the model wrote (their newest version is
    // not known), and nothing is left out.
    assert_eq!(target(&p, 1), "3.0.15-1~deb12u2");
    assert_eq!(target(&p, 2), "3.0.15-1~deb12u2");
    assert!(p.refused_steps.is_empty());
    assert_eq!(p.procedure.affected_not_planned, None);
    assert_eq!(p.procedure.steps.len(), 6);
}

/// The version the model wrote is replaced whatever it is, as long as it
/// is a version: below the fixed one, above the newest one, or one apt
/// never had.
#[test]
fn the_target_comes_from_the_facts_never_from_the_answer() {
    let f = facts_newest(&[("nginx", known("1.22.1-9+deb12u3"))]);
    for written in [
        "1.22.1-9+deb12u0",
        "1.22.1-9+deb12u9",
        "99:9",
        "1.22.1-9+deb12u2",
    ] {
        let p = accepted(&f, &good_with(|v| v["steps"][3]["to"] = json!(written)));
        assert_eq!(target(&p, 3), "1.22.1-9+deb12u3", "{written}");
        assert_eq!(p.procedure.to_replaced.len(), 1, "{written}");
        assert_eq!(p.procedure.to_replaced[0].proposed, written);
    }
    // What the answer says about the record is overwritten.
    let forged = good_with(|v| {
        v["to_replaced"] = json!([{"step": 1, "proposed": "1.0", "used": "3.0.15-1~deb12u2"}])
    });
    let p = accepted(&f, &forged);
    assert_eq!(p.procedure.to_replaced.len(), 1);
    assert_eq!(p.procedure.to_replaced[0].step, 3);
    let p = accepted(&facts(), &forged);
    assert!(p.procedure.to_replaced.is_empty());
    assert!(!plan_text(&p).contains("to_replaced"));
    // A target that is not a version is refused as before, under the
    // validation's code, and never recorded.
    let e = run_with(
        &f,
        &good_with(|v| v["steps"][3]["to"] = json!("not a version")),
        1,
        1,
    )
    .unwrap_err();
    assert_eq!((e.code, e.step), ("bad_version", Some(3)));
}

/// rsync installed as 3.2.7-1ubuntu1.5 with a fix in
/// 3.2.8-0ubuntu0.24.04.1, and an answer that upgrades it to that
/// version: the facts, the package database and the answer.
fn rsync_case() -> (Facts, pezate_pkgdb::Db, String) {
    let status = b"Package: rsync\nStatus: install ok installed\nArchitecture: amd64\n\
                   Version: 3.2.7-1ubuntu1.5\n";
    let advisories = br#"{"schema":"pezate-advisories/1","advisories":[
        {"cve":"CVE-2026-20001","package":"rsync","fixed":"3.2.8-0ubuntu0.24.04.1"}]}"#;
    let db = pezate_pkgdb::parse_dpkg_status(status).unwrap();
    let file = AdvisoryFile::parse(advisories, Format::Deb).unwrap();
    let mut allow = pezate_config::parse(include_bytes!("../tests/fixtures/pezate.toml"))
        .unwrap()
        .allow;
    allow.packages.push("rsync".into());
    let header = Header::new(
        "pp-20261219-0001",
        "0123456789abcdef0123456789abcdef",
        "2026-12-19T03:00:00Z",
        "2026-12-20T03:00:00Z",
    );
    let f = gather(&db, &file, &allow, header).unwrap();
    assert_eq!(f.advisories[0].apt_newest, AptNewest::Unknown);
    let answer = json!({
        "schema": "procedure/v1",
        "plan_id": "pp-20261219-0001",
        "host_id": "0123456789abcdef0123456789abcdef",
        "created_at": "2026-12-19T03:00:00Z",
        "expires_at": "2026-12-20T03:00:00Z",
        "inventory_hash": f.header.inventory_hash,
        "steps": [
            {"op": "snapshot"},
            {"op": "package", "action": "upgrade", "name": "rsync",
             "from": "3.2.7-1ubuntu1.5", "to": "3.2.8-0ubuntu0.24.04.1",
             "cves": ["CVE-2026-20001"]},
        ],
    })
    .to_string();
    (f, db, answer)
}

/// The facts of [`rsync_case`] after reading a lists directory that
/// holds `stanzas` in one list.
fn rsync_with_lists(stanzas: &str) -> (Facts, String) {
    let (mut f, db, answer) = rsync_case();
    let lists = temp_dir();
    let prefix = "archive.example.invalid_ubuntu_dists_noble-updates_";
    put(&lists, &format!("{prefix}InRelease"), &inrelease(RELEASE));
    put(
        &lists,
        &format!("{prefix}main_binary-amd64_Packages"),
        stanzas,
    );
    let scan = crate::apt_lists::read(&lists, uid_of(&lists), &crate::apt_lists::wanted(&f, &db));
    assert_eq!(scan.code, None);
    assert!(scan.complete);
    f.set_apt_newest(&db, &scan);
    (f, answer)
}

/// The case found on a host: the advisory's fixed version was
/// superseded in the archive, so apt's lists only hold the next one.
#[test]
fn a_superseded_fixed_version_is_replaced_by_the_one_in_the_lists() {
    let (f, db, answer) = rsync_case();
    let mut f = f;
    // Before the lists are read: the rule of before, the model's version.
    let p = accepted(&f, &answer);
    assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.1");
    assert!(p.procedure.to_replaced.is_empty());

    // The lists hold only the version that superseded it.
    let lists = temp_dir();
    let prefix = "archive.example.invalid_ubuntu_dists_noble-security_";
    put(&lists, &format!("{prefix}InRelease"), &inrelease(RELEASE));
    put(
        &lists,
        &format!("{prefix}main_binary-amd64_Packages"),
        &[
            stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
            stanza("rsync", "i386", "3.2.8-0ubuntu0.24.04.9"),
            stanza("libssl3t64", "amd64", "3.2.8-0ubuntu0.24.04.2"),
        ]
        .concat(),
    );
    let scan = crate::apt_lists::read(&lists, uid_of(&lists), &crate::apt_lists::wanted(&f, &db));
    f.set_apt_newest(&db, &scan);
    assert_eq!(f.advisories[0].apt_newest, known("3.2.8-0ubuntu0.24.04.2"));
    let p = accepted(&f, &answer);
    assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.2");
    assert_eq!(
        p.procedure.to_replaced,
        [ToReplaced {
            step: 1,
            proposed: "3.2.8-0ubuntu0.24.04.1".into(),
            used: "3.2.8-0ubuntu0.24.04.2".into(),
        }]
    );
    assert!(p.refused_steps.is_empty());
    assert_eq!(p.procedure.affected_not_planned, None);
    assert!(plan_text(&p).contains("\"to\":\"3.2.8-0ubuntu0.24.04.2\""));
}

/// The newest version is phased at 30 percent and an older version
/// that is not phased fixes the package: the older one is used.
#[test]
fn a_phased_newest_version_is_passed_over_for_one_that_is_not() {
    let (f, answer) = rsync_with_lists(
        &[
            stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
            phased_stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.3", "30"),
        ]
        .concat(),
    );
    assert_eq!(f.advisories[0].apt_newest, known("3.2.8-0ubuntu0.24.04.2"));
    let p = accepted(&f, &answer);
    assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.2");
    assert_eq!(
        p.procedure.to_replaced[0].proposed,
        "3.2.8-0ubuntu0.24.04.1"
    );
    assert!(p.refused_steps.is_empty());
    // At 100 the newest version is a normal one, and used.
    let (f, answer) = rsync_with_lists(
        &[
            stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
            phased_stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.3", "100"),
        ]
        .concat(),
    );
    let p = accepted(&f, &answer);
    assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.3");
    // Phased in one list and not in another: not phased, and used.
    let (f, answer) = rsync_with_lists(
        &[
            stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
            phased_stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.3", "30"),
            stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.3"),
        ]
        .concat(),
    );
    let p = accepted(&f, &answer);
    assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.3");
    // The percentage is in no request: the facts do not hold it.
    let (plain, _, _) = rsync_case();
    assert_eq!(
        build_request(&f, MODEL).unwrap(),
        build_request(&plain, MODEL).unwrap()
    );
}

/// The newest version is phased and the newest one that is not phased
/// is below the fixed version: apt may offer the phased one on this
/// host, so the step is not refused. The rule of before applies.
#[test]
fn a_phased_fix_keeps_the_rule_of_before() {
    for older in [
        Some("3.2.7-1ubuntu1.6"),
        Some("3.2.7-1ubuntu1.5"),
        // Only the phased version is listed.
        None,
    ] {
        for pct in ["30", "0", "not a number"] {
            let mut text = phased_stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2", pct);
            if let Some(v) = older {
                text.push_str(&stanza("rsync", "amd64", v));
            }
            let (f, answer) = rsync_with_lists(&text);
            assert_eq!(f.advisories[0].apt_newest, AptNewest::Unknown, "{older:?}");
            // The model's version stands, as before the lists were read.
            let p = accepted(&f, &answer);
            assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.1");
            assert!(p.procedure.to_replaced.is_empty() && p.refused_steps.is_empty());
            assert_eq!(p.procedure.affected_not_planned, None);
            // And a target below the fixed version is refused, as before.
            let low = answer.replace(
                "\"to\":\"3.2.8-0ubuntu0.24.04.1\"",
                "\"to\":\"3.2.7-1ubuntu1.6\"",
            );
            assert_ne!(low, answer);
            let e = run_with(&f, &low, 1, 1).unwrap_err();
            assert_eq!((e.code, e.step), ("below_fixed", Some(1)));
        }
    }
    // Without a phased version the same lists refuse the step.
    let (f, answer) = rsync_with_lists(&stanza("rsync", "amd64", "3.2.7-1ubuntu1.6"));
    let e = run_with(&f, &answer, 1, 1).unwrap_err();
    assert_eq!((e.code, e.step), (CANDIDATE_BELOW_FIXED, Some(1)));
}

/// The model's version is in the lists but is not the newest there
/// (apt may pick it: a pin, a default release, a phased update): it
/// fixes the package and is above the installed version, so it stays.
#[test]
fn a_listed_target_that_is_not_the_newest_is_kept() {
    for newer in [
        stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
        phased_stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2", "30"),
    ] {
        let (f, answer) =
            rsync_with_lists(&[stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.1"), newer].concat());
        assert!(matches!(f.advisories[0].apt_newest, AptNewest::Known(_)));
        assert_eq!(
            f.advisories[0].apt_listed,
            ["3.2.8-0ubuntu0.24.04.1", "3.2.8-0ubuntu0.24.04.2"]
        );
        let p = accepted(&f, &answer);
        assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.1");
        assert!(p.procedure.to_replaced.is_empty() && p.refused_steps.is_empty());
        assert!(!plan_text(&p).contains("to_replaced"));
    }
    // Listed for another architecture only: not this package's, replaced.
    let (f, answer) = rsync_with_lists(
        &[
            stanza("rsync", "i386", "3.2.8-0ubuntu0.24.04.1"),
            stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
        ]
        .concat(),
    );
    let p = accepted(&f, &answer);
    assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.2");
    // Listed, but below the fixed version: replaced by the newest.
    let (f, answer) = rsync_with_lists(
        &[
            stanza("rsync", "amd64", "3.2.7-1ubuntu1.6"),
            stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
        ]
        .concat(),
    );
    let low = answer.replace(
        "\"to\":\"3.2.8-0ubuntu0.24.04.1\"",
        "\"to\":\"3.2.7-1ubuntu1.6\"",
    );
    assert_ne!(low, answer);
    let p = accepted(&f, &low);
    assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.2");
    assert_eq!(p.procedure.to_replaced[0].proposed, "3.2.7-1ubuntu1.6");
    // Listed, but the installed version itself: replaced too.
    let (f, answer) = rsync_with_lists(
        &[
            stanza("rsync", "amd64", "3.2.7-1ubuntu1.5"),
            stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
        ]
        .concat(),
    );
    let same = answer.replace(
        "\"to\":\"3.2.8-0ubuntu0.24.04.1\"",
        "\"to\":\"3.2.7-1ubuntu1.5\"",
    );
    let p = accepted(&f, &same);
    assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.2");
    // The listed versions are in no request.
    let (plain, _, _) = rsync_case();
    assert_eq!(
        build_request(&f, MODEL).unwrap(),
        build_request(&plain, MODEL).unwrap()
    );
}

/// The fix is only in an archive that is left out for `NotAutomatic`
/// (backports, proposed): the package is not said to have no fix. The
/// step stays under the rule of before.
#[test]
fn a_fix_only_in_a_not_automatic_archive_keeps_the_rule_of_before() {
    let backports = format!("{RELEASE}NotAutomatic: yes\nButAutomaticUpgrades: yes\n");
    for main in [
        // Below the fixed version in the lists that are used.
        stanza("rsync", "amd64", "3.2.7-1ubuntu1.6"),
        // Not in them at all.
        stanza("libssl3t64", "amd64", "3.0.13-0ubuntu3"),
    ] {
        for in_backports in [true, false] {
            let (mut f, db, answer) = rsync_case();
            let lists = temp_dir();
            let prefix = "archive.example.invalid_ubuntu_dists_noble-updates_";
            put(&lists, &format!("{prefix}InRelease"), &inrelease(RELEASE));
            put(
                &lists,
                &format!("{prefix}main_binary-amd64_Packages"),
                &main,
            );
            let bpo = "archive.example.invalid_ubuntu_dists_noble-backports_";
            put(&lists, &format!("{bpo}InRelease"), &inrelease(&backports));
            let name = if in_backports { "rsync" } else { "libssl3t64" };
            put(
                &lists,
                &format!("{bpo}main_binary-amd64_Packages"),
                &stanza(name, "amd64", "3.2.8-0ubuntu0.24.04.2"),
            );
            let scan =
                crate::apt_lists::read(&lists, uid_of(&lists), &crate::apt_lists::wanted(&f, &db));
            assert_eq!((scan.code, scan.complete), (None, true));
            assert_eq!((scan.lists_used, scan.lists_not_automatic), (1, 1));
            f.set_apt_newest(&db, &scan);
            if in_backports {
                assert_eq!(f.advisories[0].apt_newest, AptNewest::Unknown);
                let p = accepted(&f, &answer);
                assert_eq!(target(&p, 1), "3.2.8-0ubuntu0.24.04.1");
                assert!(p.procedure.to_replaced.is_empty() && p.refused_steps.is_empty());
                assert_eq!(p.procedure.affected_not_planned, None);
            } else {
                // No list holds the name: refused as before.
                let e = run_with(&f, &answer, 1, 1).unwrap_err();
                assert_eq!(e.step, Some(1));
                assert!([NO_CANDIDATE, CANDIDATE_BELOW_FIXED].contains(&e.code));
            }
        }
    }
}

/// The key that decides whether the model is asked again covers what
/// the lists say, and the request does not: the same request with
/// other lists gives another key.
#[test]
fn other_lists_give_another_unchanged_key() {
    use crate::last_request::{neutral_request, unchanged_key, KeyInputs};
    let (plain, _, _) = rsync_case();
    let cases = [
        rsync_with_lists(&stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2")).0,
        rsync_with_lists(&stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.3")).0,
        // The same newest version, another version listed beside it.
        rsync_with_lists(
            &[
                stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.1"),
                stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
            ]
            .concat(),
        )
        .0,
        // The newest version is phased: the one below it is used.
        rsync_with_lists(
            &[
                stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.2"),
                phased_stanza("rsync", "amd64", "3.2.8-0ubuntu0.24.04.3", "30"),
            ]
            .concat(),
        )
        .0,
        rsync_with_lists(&stanza("rsync", "amd64", "3.2.7-1ubuntu1.6")).0,
        rsync_with_lists(&stanza("libssl3t64", "amd64", "3.0.13-0ubuntu3")).0,
        plain.clone(),
    ];
    let lang = pezate_config::Language::En;
    let request = neutral_request(&plain, MODEL, lang).unwrap();
    let mut keys = Vec::new();
    for f in &cases {
        assert_eq!(neutral_request(f, MODEL, lang).unwrap(), request);
        let hash = f.apt_newest_hash();
        assert!(pezate_plan_model::is_sha256(&hash), "{hash}");
        assert_eq!(hash, f.clone().apt_newest_hash());
        let key = unchanged_key(&KeyInputs {
            backend: "chat_completions",
            model: MODEL,
            endpoint: "https://ai.example.invalid/v1",
            config_sha256: "sha256:config",
            request: &request,
            apt_newest: &hash,
        });
        assert!(!keys.contains(&key), "{:?}", f.advisories[0].apt_newest);
        keys.push(key);
    }
}

/// A step whose target already is the newest version stays as it is:
/// no record, so no line on the screens.
#[test]
fn a_target_equal_to_the_newest_version_is_left_unchanged() {
    let f = facts_newest(&[
        ("libssl3", known("3.0.15-1~deb12u2")),
        ("openssl", known("3.0.15-1~deb12u2")),
        ("nginx", known("1.22.1-9+deb12u1")),
    ]);
    let p = accepted(&f, GOOD);
    let plain = accepted(&facts(), GOOD);
    assert!(p.procedure.to_replaced.is_empty());
    assert!(!plan_text(&p).contains("to_replaced"));
    assert!(p.refused_steps.is_empty());
    // Byte for byte the procedure made without the lists.
    assert_eq!(p.bytes, plain.bytes);
    assert_eq!(p.meta.plan_hash, plain.meta.plan_hash);
}

/// The newest version is below the package's highest fixed version: the
/// step is left out and the package is listed as affected and not
/// planned.
#[test]
fn a_newest_version_below_the_fixed_one_refuses_the_step() {
    for newest in ["1.22.1-9+deb12u0", "1.22.1-9", "1.22.1-9+deb12u1~pre1"] {
        let f = facts_newest(&[("nginx", known(newest))]);
        let p = accepted(&f, GOOD);
        assert_eq!(
            p.refused_steps,
            [RefusedStep {
                step: 3,
                package: "nginx".into(),
                code: CANDIDATE_BELOW_FIXED,
            }],
            "{newest}"
        );
        assert_eq!(not_planned(&p), ["nginx"]);
        // The other steps are there, in order; nginx's upgrade is not.
        assert_eq!(p.procedure.steps.len(), 5);
        assert!(!plan_text(&p).contains("\"name\":\"nginx\",\"op\":\"package\""));
        assert_eq!(target(&p, 1), "3.0.15-1~deb12u2");
        assert_eq!(target(&p, 2), "3.0.15-1~deb12u2");
        assert!(p.procedure.to_replaced.is_empty());
        assert_eq!(pezate_plan_model::parse(&p.bytes).unwrap(), p.procedure);
        let events = events("pp-1", &p.refused_steps);
        assert_eq!(
            events,
            [json!({"plan_id": "pp-1", "step": 3, "package": "nginx",
                    "code": "candidate_below_fixed"})]
        );
    }
}

/// One CVE of the package has a higher fixed version than the others:
/// the newest version must reach the highest, whichever CVE the step
/// names.
#[test]
fn the_highest_fixed_version_of_all_cves_counts() {
    let advisories = br#"{"schema":"pezate-advisories/1","advisories":[
        {"cve":"CVE-2026-10001","package":"openssl","fixed":"3.0.15-1~deb12u2"},
        {"cve":"CVE-2026-10002","package":"nginx","fixed":"1.22.1-9+deb12u1"},
        {"cve":"CVE-2026-10009","package":"nginx","fixed":"1.22.1-9+deb12u4"}]}"#;
    let db =
        pezate_pkgdb::parse_dpkg_status(include_bytes!("../tests/fixtures/dpkg-status")).unwrap();
    let file = AdvisoryFile::parse(advisories, Format::Deb).unwrap();
    let allow = pezate_config::parse(include_bytes!("../tests/fixtures/pezate.toml"))
        .unwrap()
        .allow;
    let header = Header::new(
        "pp-20261122-0001",
        "0123456789abcdef0123456789abcdef",
        "2026-11-22T03:00:00Z",
        "2026-11-23T03:00:00Z",
    );
    let mut f = gather(&db, &file, &allow, header).unwrap();
    let nginx = |f: &mut Facts, n: AptNewest| {
        f.advisories
            .iter_mut()
            .find(|a| a.package == "nginx")
            .unwrap()
            .apt_newest = n;
    };
    // The answer: openssl and nginx, nginx for the first CVE only.
    let answer = good_with(|v| {
        let steps = v["steps"].as_array_mut().unwrap();
        steps.remove(1);
        steps[2]["to"] = json!("1.22.1-9+deb12u4");
    });
    // Above the first CVE's fixed version, below the second's.
    nginx(&mut f, known("1.22.1-9+deb12u3"));
    let p = accepted(&f, &answer);
    assert_eq!(p.refused_steps.len(), 1);
    assert_eq!(p.refused_steps[0].code, CANDIDATE_BELOW_FIXED);
    assert_eq!(p.refused_steps[0].step, 2);
    assert_eq!(not_planned(&p), ["nginx"]);
    // At the highest: used.
    nginx(&mut f, known("1.22.1-9+deb12u4"));
    let p = accepted(&f, &answer);
    assert!(p.refused_steps.is_empty() && p.procedure.to_replaced.is_empty());
    nginx(&mut f, known("1.22.1-9+deb12u5"));
    let p = accepted(&f, &answer);
    assert_eq!(target(&p, 2), "1.22.1-9+deb12u5");
    assert_eq!(p.procedure.to_replaced[0].step, 2);
}

#[test]
fn a_package_that_is_not_in_the_lists_refuses_the_step() {
    let f = facts_newest(&[("libssl3", AptNewest::NotListed)]);
    let p = accepted(&f, GOOD);
    assert_eq!(
        p.refused_steps,
        [RefusedStep {
            step: 1,
            package: "libssl3".into(),
            code: NO_CANDIDATE,
        }]
    );
    assert_eq!(not_planned(&p), ["libssl3"]);
    assert_eq!(p.procedure.steps.len(), 5);
    // A replacement after a step that was left out is recorded by the
    // index the step has in the procedure.
    let f = facts_newest(&[
        ("libssl3", AptNewest::NotListed),
        ("nginx", known("1.22.1-9+deb12u2")),
    ]);
    let p = accepted(&f, GOOD);
    assert_eq!(p.refused_steps[0].step, 1);
    assert_eq!(p.procedure.to_replaced[0].step, 2);
    assert_eq!(target(&p, 2), "1.22.1-9+deb12u2");
    assert_eq!(pezate_plan_model::parse(&p.bytes).unwrap(), p.procedure);
}

/// When every step that changes something is left out, the answer is
/// refused with the code at the first such step: a procedure of a
/// snapshot, restarts and checks fixes nothing.
#[test]
fn an_answer_left_without_a_change_is_refused() {
    let f = facts_newest(&[
        ("libssl3", AptNewest::NotListed),
        ("openssl", known("3.0.15-1~deb12u1")),
        ("nginx", AptNewest::NotListed),
    ]);
    let e = run_with(&f, GOOD, 1200, 340).unwrap_err();
    assert_eq!((e.code, e.step), (NO_CANDIDATE, Some(1)));
    assert_eq!(e.tokens.unwrap().input_tokens, 1200);
    let f = facts_newest(&[
        ("libssl3", known("3.0.15-1~deb12u1")),
        ("openssl", AptNewest::NotListed),
        ("nginx", AptNewest::NotListed),
    ]);
    let e = run_with(&f, GOOD, 1200, 340).unwrap_err();
    assert_eq!((e.code, e.step), (CANDIDATE_BELOW_FIXED, Some(1)));
}

/// The lists say nothing (unreadable, missing, compressed): the rule of
/// before applies, unchanged.
#[test]
fn an_unknown_newest_version_keeps_the_rule_of_before() {
    let f = facts();
    assert!(f
        .advisories
        .iter()
        .all(|a| a.apt_newest == AptNewest::Unknown));
    // At or above the fixed version: accepted as written.
    for written in ["1.22.1-9+deb12u1", "1.22.1-9+deb12u7", "1:0.1"] {
        let p = accepted(&f, &good_with(|v| v["steps"][3]["to"] = json!(written)));
        assert_eq!(target(&p, 3), written);
        assert!(p.procedure.to_replaced.is_empty() && p.refused_steps.is_empty());
    }
    // Below it: the whole answer is refused, as before.
    let e = run_with(
        &f,
        &good_with(|v| v["steps"][3]["to"] = json!("1.22.1-9+deb12u0")),
        1,
        1,
    )
    .unwrap_err();
    assert_eq!((e.code, e.step), ("below_fixed", Some(3)));

    // A lists directory that cannot be used gives exactly these facts.
    let db =
        pezate_pkgdb::parse_dpkg_status(include_bytes!("../tests/fixtures/dpkg-status")).unwrap();
    let none = temp_dir();
    for scan in [
        crate::apt_lists::read(
            &none.join("missing"),
            uid_of(&none),
            &crate::apt_lists::wanted(&f, &db),
        ),
        crate::apt_lists::read(&none, uid_of(&none), &crate::apt_lists::wanted(&f, &db)),
        crate::apt_lists::Scan::unknown(crate::apt_lists::LISTS_FILE_TOO_LARGE),
    ] {
        let mut g = facts();
        g.set_apt_newest(&db, &scan);
        assert_eq!(g, f);
    }
}

/// A reading that left a list out does not refuse a step: the list left
/// out may hold the package, or its fix.
#[test]
fn an_incomplete_reading_never_refuses_a_step() {
    let db =
        pezate_pkgdb::parse_dpkg_status(include_bytes!("../tests/fixtures/dpkg-status")).unwrap();
    let lists = temp_dir();
    let prefix = "repo.example.invalid_debian_dists_stable_";
    put(&lists, &format!("{prefix}InRelease"), &inrelease(RELEASE));
    put(
        &lists,
        &format!("{prefix}main_binary-amd64_Packages"),
        &[
            stanza("nginx", "amd64", "1.22.1-9"),
            stanza("openssl", "amd64", "3.0.15-1~deb12u4"),
        ]
        .concat(),
    );
    let read = |f: &Facts| {
        crate::apt_lists::read(&lists, uid_of(&lists), &crate::apt_lists::wanted(f, &db))
    };
    // Complete: nginx is below its fixed version, libssl3 is not listed.
    let mut f = facts();
    f.set_apt_newest(&db, &read(&f));
    let state = |f: &Facts, name: &str| {
        f.advisories
            .iter()
            .find(|a| a.package == name)
            .unwrap()
            .apt_newest
            .clone()
    };
    assert_eq!(state(&f, "nginx"), known("1.22.1-9"));
    assert_eq!(state(&f, "libssl3"), AptNewest::NotListed);
    assert_eq!(state(&f, "openssl"), known("3.0.15-1~deb12u4"));
    let p = accepted(&f, GOOD);
    assert_eq!(p.refused_steps.len(), 2);
    assert_eq!(not_planned(&p), ["libssl3", "nginx"]);
    assert_eq!(p.procedure.to_replaced[0].step, 1);
    // A compressed list beside it: both become unknown; a version that
    // fixes the package is still used.
    put(
        &lists,
        &format!("{prefix}contrib_binary-amd64_Packages.xz"),
        "x",
    );
    let mut f = facts();
    f.set_apt_newest(&db, &read(&f));
    assert_eq!(state(&f, "nginx"), AptNewest::Unknown);
    assert_eq!(state(&f, "libssl3"), AptNewest::Unknown);
    assert_eq!(state(&f, "openssl"), known("3.0.15-1~deb12u4"));
    let p = accepted(&f, GOOD);
    assert!(p.refused_steps.is_empty());
    assert_eq!(target(&p, 2), "3.0.15-1~deb12u4");
    assert_eq!(target(&p, 3), "1.22.1-9+deb12u1");
}

/// Epoch, `~` and `+` in the comparison with the fixed and the installed
/// version (Debian Policy 5.6.12). `zlib1g` is installed as
/// `1:1.2.13.dfsg-1`.
#[test]
fn the_comparison_is_the_debian_ordering() {
    let advisories = br#"{"schema":"pezate-advisories/1","advisories":[
        {"cve":"CVE-2026-10005","package":"zlib1g","fixed":"1:1.2.13.dfsg-2"}]}"#;
    let db =
        pezate_pkgdb::parse_dpkg_status(include_bytes!("../tests/fixtures/dpkg-status")).unwrap();
    let file = AdvisoryFile::parse(advisories, Format::Deb).unwrap();
    let mut allow = pezate_config::parse(include_bytes!("../tests/fixtures/pezate.toml"))
        .unwrap()
        .allow;
    allow.packages.push("zlib1g".into());
    let header = Header::new(
        "pp-20261122-0001",
        "0123456789abcdef0123456789abcdef",
        "2026-11-22T03:00:00Z",
        "2026-11-23T03:00:00Z",
    );
    let base = gather(&db, &file, &allow, header).unwrap();
    let answer = good_with(|v| {
        v["steps"] = json!([
            {"op": "snapshot"},
            {"op": "package", "action": "upgrade", "name": "zlib1g",
             "from": "1:1.2.13.dfsg-1", "to": "1:1.2.13.dfsg-2",
             "cves": ["CVE-2026-10005"]},
            {"op": "package", "action": "hold", "name": "zlib1g", "from": "1:1.2.13.dfsg-1"},
        ])
    });
    let with = |newest: &str| {
        let mut f = base.clone();
        f.advisories[0].apt_newest = known(newest);
        run_with(&f, &answer, 1, 1).unwrap()
    };
    // At least the fixed version: used. As text, some of these are
    // "smaller" than the fixed version.
    for newest in [
        "1:1.2.13.dfsg-2+b1",
        "1:1.2.13.dfsg-2+deb12u1",
        "1:1.2.13.dfsg-10",
        "1:1.3~rc1-1",
        "2:0.1-1",
        "10:0.1-1",
    ] {
        let p = with(newest);
        assert_eq!(target(&p, 1), newest);
        assert_eq!(p.procedure.to_replaced[0].used, newest);
        assert!(p.refused_steps.is_empty(), "{newest}");
    }
    // The same version written with nothing different: no record.
    assert!(with("1:1.2.13.dfsg-2").procedure.to_replaced.is_empty());
    // Below the fixed version: `~` sorts before the end, a missing epoch
    // is epoch 0, digits compare as numbers. As text, some of these are
    // "greater".
    for newest in [
        "1:1.2.13.dfsg-2~bpo12+1",
        "1:1.2.13.dfsg-2~",
        "1.2.13.dfsg-3",
        "9.9-9",
        "0:9.9-9",
        "1:1.2.13.dfsg-1+b9",
        "1:1.2.9.dfsg-9",
    ] {
        let p = with(newest);
        assert_eq!(p.refused_steps.len(), 1, "{newest}");
        assert_eq!(p.refused_steps[0].code, CANDIDATE_BELOW_FIXED, "{newest}");
        assert_eq!(not_planned(&p), ["zlib1g"]);
    }
}

/// A step that fails a check of its own is not left out quietly: the
/// answer is refused under that check's code.
#[test]
fn a_step_that_fails_another_check_is_refused_as_before() {
    let f = facts_newest(&[
        ("nginx", AptNewest::NotListed),
        ("libssl3", known("3.0.15-1~deb12u9")),
    ]);
    for (answer, code, step) in [
        (
            good_with(|v| v["steps"][3]["from"] = json!("1.22.1-8")),
            "from_mismatch",
            3,
        ),
        (
            good_with(|v| v["steps"][3]["cves"] = json!(["CVE-2026-10001"])),
            "unknown_cve",
            3,
        ),
        (
            good_with(|v| v["steps"][1]["cves"] = json!([])),
            "no_cves",
            1,
        ),
        (
            good_with(|v| v["steps"][1]["name"] = json!("zlib1g")),
            "package_not_affected",
            1,
        ),
    ] {
        let e = run_with(&f, &answer, 1, 1).unwrap_err();
        assert_eq!((e.code, e.step), (code, Some(step)), "{answer}");
    }
    // A hold has no target: nothing to replace or refuse.
    let hold = good_with(|v| {
        v["steps"][3] = json!({"op": "package", "action": "hold", "name": "nginx",
                               "from": "1.22.1-9"})
    });
    let p = accepted(&f, &hold);
    assert!(p.refused_steps.is_empty());
    assert_eq!(not_planned(&p), ["nginx"]);
}

/// The request is made from the facts, and the newest versions are not
/// in it: nothing read from the apt lists is sent to a model. The facts
/// document has no format version; the field is simply never encoded.
#[test]
fn the_newest_versions_are_not_part_of_the_request() {
    let plain = facts();
    let f = facts_newest(&[
        ("nginx", known("1.22.1-9+deb12u77")),
        ("libssl3", AptNewest::NotListed),
    ]);
    assert_ne!(f, plain);
    let (a, b) = (
        build_request(&plain, MODEL).unwrap(),
        build_request(&f, MODEL).unwrap(),
    );
    assert_eq!(a, b);
    assert!(!b.user.contains("deb12u77") && !b.system.contains("deb12u77"));
    let encoded = pezate_plan_model::canonical_of(&f).unwrap();
    assert_eq!(encoded, pezate_plan_model::canonical_of(&plain).unwrap());
    let v: Value = serde_json::from_slice(&encoded).unwrap();
    for a in v["advisories"].as_array().unwrap() {
        assert!(a.get("apt_newest").is_none(), "{a}");
    }
    assert!(!String::from_utf8(encoded).unwrap().contains("apt"));
}

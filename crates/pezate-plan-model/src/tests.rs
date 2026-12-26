// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use pezate_pkgver::Format;

const CTX: Context = Context {
    format: Format::Deb,
};

fn sample() -> Procedure {
    Procedure {
        schema: SCHEMA.to_string(),
        plan_id: "pp-20261121-0001".to_string(),
        host_id: "0123456789abcdef0123456789abcdef".to_string(),
        created_at: "2026-11-21T03:00:00Z".to_string(),
        expires_at: "2026-11-22T03:00:00Z".to_string(),
        inventory_hash: format!("sha256:{}", "a".repeat(64)),
        steps: vec![
            Step::Snapshot {},
            Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: "openssl".to_string(),
                from: "3.0.13-0ubuntu3.4".to_string(),
                to: Some("3.0.13-0ubuntu3.5".to_string()),
                cves: vec!["CVE-2026-12345".to_string()],
            }),
            Step::Unit(UnitStep {
                action: UnitAction::Restart,
                name: "nginx.service".to_string(),
            }),
            Step::Check(CheckStep {
                kind: CheckKind::UnitActive,
                name: Some("nginx.service".to_string()),
                port: None,
                url: None,
                expect: None,
                profile: None,
            }),
            Step::Check(CheckStep {
                kind: CheckKind::Port,
                name: None,
                port: Some(443),
                url: None,
                expect: None,
                profile: None,
            }),
        ],
        explain: Some("reference only".to_string()),
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    }
}

fn bytes_of(p: &Procedure) -> Vec<u8> {
    canonical(p).unwrap()
}

fn refuse(p: &Procedure) -> &'static str {
    match validate(p, &CTX) {
        Ok(()) => panic!("should be refused: {p:?}"),
        Err(e) => e.code,
    }
}

#[test]
fn round_trip() {
    let p = sample();
    let b = bytes_of(&p);
    let back = parse(&b).unwrap();
    assert_eq!(back, p);
    validate(&back, &CTX).unwrap();
    assert_eq!(hash(&back).unwrap(), hash_bytes(&b));
    assert!(hash_bytes(&b).starts_with("sha256:"));
    assert_eq!(hash_bytes(&b).len(), 7 + 64);
}

#[test]
fn canonical_is_sorted_and_compact() {
    let b = String::from_utf8(bytes_of(&sample())).unwrap();
    assert!(b.starts_with("{\"created_at\":"));
    assert!(!b.contains(' ') || b.contains("reference only"));
    assert!(!b.contains('\n'));
    // Inside a step the tag sorts with the other keys.
    assert!(b.contains("{\"op\":\"snapshot\"}"));
}

#[test]
fn refuses_non_canonical_input() {
    let b = String::from_utf8(bytes_of(&sample())).unwrap();
    let spaced = b.replacen(",", ", ", 1);
    assert_eq!(parse(spaced.as_bytes()).unwrap_err().code, "not_canonical");
    let escaped = b.replacen("openssl", "\\u006fpenssl", 1);
    assert_eq!(parse(escaped.as_bytes()).unwrap_err().code, "not_canonical");
}

#[test]
fn refuses_unknown_and_duplicate_keys() {
    let b = String::from_utf8(bytes_of(&sample())).unwrap();
    let unknown = b.replacen("{\"created_at\"", "{\"admin\":true,\"created_at\"", 1);
    assert_eq!(parse(unknown.as_bytes()).unwrap_err().code, "bad_json");
    let in_step = b.replacen("{\"op\":\"snapshot\"}", "{\"op\":\"snapshot\",\"x\":1}", 1);
    assert_eq!(parse(in_step.as_bytes()).unwrap_err().code, "bad_json");
    // Unknown keys inside every kind of step.
    for (needle, with_extra) in [
        (
            "{\"action\":\"upgrade\"",
            "{\"action\":\"upgrade\",\"aa\":1",
        ),
        (
            "{\"action\":\"restart\"",
            "{\"action\":\"restart\",\"aa\":1",
        ),
        ("{\"kind\":\"port\"", "{\"aa\":1,\"kind\":\"port\""),
    ] {
        assert!(b.contains(needle), "{needle}");
        let bad = b.replacen(needle, with_extra, 1);
        assert!(parse(bad.as_bytes()).is_err(), "{with_extra}");
    }
    let mut p = sample();
    p.steps.push(Step::File(FileStep {
        path: "/etc/x".into(),
        before_sha256: None,
        content: "c".into(),
    }));
    p.steps.push(Step::LevelB(script_step(1)));
    let b2 = String::from_utf8(bytes_of(&p)).unwrap();
    for (needle, with_extra) in [
        ("{\"content\":\"c\"", "{\"aa\":1,\"content\":\"c\""),
        ("{\"canon_bytes\"", "{\"aa\":1,\"canon_bytes\""),
        ("{\"bytes\":", "{\"aa\":1,\"bytes\":"),
    ] {
        assert!(b2.contains(needle), "{needle}");
        let bad = b2.replacen(needle, with_extra, 1);
        assert!(parse(bad.as_bytes()).is_err(), "{with_extra}");
    }
    let dup = b.replacen(
        "\"plan_id\":\"pp-20261121-0001\"",
        "\"plan_id\":\"pp-20261121-0001\",\"plan_id\":\"pp-evil\"",
        1,
    );
    assert!(parse(dup.as_bytes()).is_err());
    let dup_in_step = b.replacen(
        "\"name\":\"openssl\"",
        "\"name\":\"openssl\",\"name\":\"bash\"",
        1,
    );
    assert!(parse(dup_in_step.as_bytes()).is_err());
}

#[test]
fn refuses_large_and_deep_input() {
    let big = vec![b' '; MAX_BYTES + 1];
    assert_eq!(parse(&big).unwrap_err().code, "too_large");
    let deep = "[".repeat(MAX_DEPTH + 1);
    assert_eq!(parse(deep.as_bytes()).unwrap_err().code, "too_deep");
    // Brackets inside strings do not count.
    let mut p = sample();
    p.explain = Some("[[[[[[[[[[[[[[[[[[[[".to_string());
    parse(&bytes_of(&p)).unwrap();
}

#[test]
fn refuses_bad_header() {
    let mut p = sample();
    p.schema = "procedure/v2".into();
    assert_eq!(refuse(&p), "bad_schema");
    let mut p = sample();
    p.plan_id = "pp-../x".into();
    assert_eq!(refuse(&p), "bad_plan_id");
    let mut p = sample();
    p.host_id = "0123".into();
    assert_eq!(refuse(&p), "bad_host_id");
    let mut p = sample();
    p.expires_at = p.created_at.clone();
    assert_eq!(refuse(&p), "bad_expires_at");
    let mut p = sample();
    p.expires_at = "2026-11-28T03:00:01Z".into();
    assert_eq!(refuse(&p), "bad_expires_at");
    let mut p = sample();
    p.expires_at = "2026-11-28T03:00:00Z".into();
    validate(&p, &CTX).unwrap();
    let mut p = sample();
    p.created_at = "2026-12-31T23:00:00Z".into();
    p.expires_at = "2027-01-01T01:00:00Z".into();
    validate(&p, &CTX).unwrap();
    let mut p = sample();
    p.created_at = "2026-13-01T00:00:00Z".into();
    assert_eq!(refuse(&p), "bad_created_at");
    let mut p = sample();
    p.inventory_hash = "md5:abc".into();
    assert_eq!(refuse(&p), "bad_inventory_hash");
}

/// The planner's upstream-old mark: in the canonical bytes when set,
/// left out when not, and bounded.
#[test]
fn upstream_old_hours_round_trip_and_bound() {
    let mut p = sample();
    p.osv_upstream_old_hours = Some(MAX_UPSTREAM_OLD_HOURS);
    let b = bytes_of(&p);
    let text = std::str::from_utf8(&b).unwrap();
    assert!(text.contains(&format!(
        "\"osv_upstream_old_hours\":{MAX_UPSTREAM_OLD_HOURS}"
    )));
    let back = parse(&b).unwrap();
    assert_eq!(back, p);
    validate(&back, &CTX).unwrap();
    p.osv_upstream_old_hours = Some(0);
    validate(&p, &CTX).unwrap();
    p.osv_upstream_old_hours = Some(MAX_UPSTREAM_OLD_HOURS + 1);
    assert_eq!(refuse(&p), "bad_osv_upstream_old_hours");
    p.osv_upstream_old_hours = None;
    assert!(!std::str::from_utf8(&bytes_of(&p))
        .unwrap()
        .contains("osv_upstream_old_hours"));
}

fn not_planned(total: u64, names: &[&str]) -> AffectedNotPlanned {
    AffectedNotPlanned {
        total,
        packages: names
            .iter()
            .map(|n| NotPlannedPackage {
                name: (*n).to_string(),
                open_cves: 2,
            })
            .collect(),
    }
}

/// The planner's list of affected packages left out: in the canonical
/// bytes when set, left out when not, and bounded.
#[test]
fn affected_not_planned_round_trip_and_bounds() {
    let mut p = sample();
    p.affected_not_planned = Some(not_planned(2, &["bash", "libc6"]));
    let b = bytes_of(&p);
    let text = std::str::from_utf8(&b).unwrap();
    assert!(
        text.contains(
            "\"affected_not_planned\":{\"packages\":[{\"name\":\"bash\",\"open_cves\":2},{\"name\":\"libc6\",\"open_cves\":2}],\"total\":2}"
        ),
        "{text}"
    );
    let back = parse(&b).unwrap();
    assert_eq!(back, p);
    validate(&back, &CTX).unwrap();
    // Unknown keys inside it are refused by the parse.
    let extra = text.replacen("\"total\":2}", "\"total\":2,\"x\":1}", 1);
    assert_eq!(parse(extra.as_bytes()).unwrap_err().code, "bad_json");
    // Left out when there is none.
    p.affected_not_planned = None;
    assert!(!std::str::from_utf8(&bytes_of(&p))
        .unwrap()
        .contains("affected_not_planned"));

    // The cut-off: exactly the first MAX_NOT_PLANNED_LISTED names.
    let names: Vec<String> = (0..=MAX_NOT_PLANNED_LISTED)
        .map(|i| format!("pkg{i:03}"))
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let max = &refs[..MAX_NOT_PLANNED_LISTED];
    p.affected_not_planned = Some(not_planned(MAX_NOT_PLANNED_TOTAL, max));
    validate(&p, &CTX).unwrap();
    p.affected_not_planned = Some(not_planned(MAX_NOT_PLANNED_LISTED as u64, max));
    validate(&p, &CTX).unwrap();

    let bad = [
        // Counts.
        not_planned(0, &[]),
        not_planned(MAX_NOT_PLANNED_TOTAL + 1, max),
        not_planned(1, &[]),
        not_planned(1, &["bash", "libc6"]),
        not_planned(MAX_NOT_PLANNED_TOTAL, &refs[..MAX_NOT_PLANNED_LISTED - 1]),
        not_planned(MAX_NOT_PLANNED_TOTAL, &refs),
        // Names: not a package name, not sorted, repeated.
        not_planned(1, &["Bad Name"]),
        not_planned(1, &["a\u{1b}[31m"]),
        not_planned(2, &["libc6", "bash"]),
        not_planned(2, &["bash", "bash"]),
        // A package the procedure upgrades.
        not_planned(1, &["openssl"]),
    ];
    for n in bad {
        p.affected_not_planned = Some(n.clone());
        assert_eq!(refuse(&p), "bad_affected_not_planned", "{n:?}");
    }
    // Open CVEs: 1 to the limit.
    for (open, ok) in [
        (0, false),
        (1, true),
        (MAX_NOT_PLANNED_OPEN_CVES, true),
        (MAX_NOT_PLANNED_OPEN_CVES + 1, false),
    ] {
        let mut n = not_planned(1, &["bash"]);
        n.packages[0].open_cves = open;
        p.affected_not_planned = Some(n);
        assert_eq!(validate(&p, &CTX).is_ok(), ok, "{open}");
        if !ok {
            assert_eq!(refuse(&p), "bad_affected_not_planned");
        }
    }
    // A hold of a listed package is not an upgrade: allowed.
    let mut held = sample();
    held.steps[1] = Step::Package(PackageStep {
        action: PackageAction::Hold,
        name: "openssl".to_string(),
        from: "3.0.13-0ubuntu3.4".to_string(),
        to: None,
        cves: Vec::new(),
    });
    held.affected_not_planned = Some(not_planned(1, &["openssl"]));
    validate(&held, &CTX).unwrap();
}

/// The planner's `to_replaced`: increasing indexes of upgrade steps, the
/// step's own `to` as `used`, a version of another text as `proposed`;
/// in the bytes only when one is listed.
#[test]
fn to_replaced_names_upgrade_steps_and_their_target() {
    let mut p = sample();
    let Step::Package(pk) = &p.steps[1] else {
        panic!("the sample's step 1 is a package step");
    };
    let used = pk.to.clone().unwrap();
    assert!(!std::str::from_utf8(&bytes_of(&p))
        .unwrap()
        .contains("to_replaced"));
    let entry = |step: usize, proposed: &str, used: &str| ToReplaced {
        step,
        proposed: proposed.to_string(),
        used: used.to_string(),
    };
    p.to_replaced = vec![entry(1, "1:2.0~rc1+b1", &used)];
    validate(&p, &CTX).unwrap();
    let b = bytes_of(&p);
    let text = std::str::from_utf8(&b).unwrap();
    assert!(
        text.contains(&format!(
            "\"to_replaced\":[{{\"proposed\":\"1:2.0~rc1+b1\",\"step\":1,\"used\":\"{used}\"}}]"
        )),
        "{text}"
    );
    assert_eq!(parse(&b).unwrap(), p);
    let long = "1".repeat(257);
    for bad in [
        // Not an upgrade step: the snapshot, a unit, past the end.
        vec![entry(0, "1.0", &used)],
        vec![entry(2, "1.0", &used)],
        vec![entry(9, "1.0", &used)],
        // Twice.
        vec![entry(1, "1.0", &used), entry(1, "1.1", &used)],
        // Not the step's target version.
        vec![entry(1, "1.0", "9.9")],
        // Not a version: empty, a space, a control, too long.
        vec![entry(1, "", &used)],
        vec![entry(1, "1.0 x", &used)],
        vec![entry(1, "1.0\n", &used)],
        vec![entry(1, &long, &used)],
        // Nothing was replaced.
        vec![entry(1, &used, &used)],
    ] {
        p.to_replaced = bad.clone();
        assert_eq!(refuse(&p), "bad_to_replaced", "{bad:?}");
    }
    // An unknown key in an entry is refused by the strict parse.
    let odd = text.replace("\"step\":1,", "\"step\":1,\"note\":\"x\",");
    assert!(parse(odd.as_bytes()).is_err());
}

/// The planner's `fixed_unverified`: increasing indexes of upgrade steps,
/// in the bytes only when one is listed.
#[test]
fn fixed_unverified_names_upgrade_steps_only() {
    let mut p = sample();
    assert!(!std::str::from_utf8(&bytes_of(&p))
        .unwrap()
        .contains("fixed_unverified"));
    p.fixed_unverified = vec![1];
    validate(&p, &CTX).unwrap();
    let b = bytes_of(&p);
    assert!(std::str::from_utf8(&b)
        .unwrap()
        .contains("\"fixed_unverified\":[1]"));
    assert_eq!(parse(&b).unwrap(), p);
    // Not an upgrade (the snapshot, a unit, past the end), repeated.
    for bad in [vec![0], vec![2], vec![9], vec![1, 1]] {
        p.fixed_unverified = bad.clone();
        assert_eq!(refuse(&p), "bad_fixed_unverified", "{bad:?}");
    }
    // A hold is not an upgrade.
    let mut held = sample();
    held.steps[1] = Step::Package(PackageStep {
        action: PackageAction::Hold,
        name: "openssl".to_string(),
        from: "3.0.13-0ubuntu3.4".to_string(),
        to: None,
        cves: Vec::new(),
    });
    held.fixed_unverified = vec![1];
    assert_eq!(refuse(&held), "bad_fixed_unverified");
}

#[test]
fn snapshot_must_come_first_and_only_first() {
    let mut p = sample();
    p.steps.remove(0);
    assert_eq!(refuse(&p), "first_not_snapshot");
    let mut p = sample();
    p.steps.push(Step::Snapshot {});
    assert_eq!(refuse(&p), "snapshot_not_first");
    let mut p = sample();
    p.steps.clear();
    assert_eq!(refuse(&p), "no_steps");
}

#[test]
fn package_rules() {
    let pkg = |f: fn(&mut PackageStep)| {
        let mut p = sample();
        if let Step::Package(s) = &mut p.steps[1] {
            f(s);
        }
        p
    };
    assert_eq!(
        refuse(&pkg(|s| s.to = Some("3.0.13-0ubuntu3.4".into()))),
        "not_newer"
    );
    assert_eq!(
        refuse(&pkg(|s| s.to = Some("3.0.13-0ubuntu3.3".into()))),
        "not_newer"
    );
    assert_eq!(refuse(&pkg(|s| s.to = None)), "missing_to");
    assert_eq!(
        refuse(&pkg(|s| s.name = "OpenSSL".into())),
        "bad_package_name"
    );
    assert_eq!(refuse(&pkg(|s| s.from = "3.0 ; rm".into())), "bad_version");
    assert_eq!(
        refuse(&pkg(|s| s.cves = vec!["CVE-26-1".into()])),
        "bad_cve"
    );
    assert_eq!(
        refuse(&pkg(|s| s.action = PackageAction::Hold)),
        "unexpected_to"
    );
    let mut hold = pkg(|s| {
        s.action = PackageAction::Hold;
        s.to = None;
    });
    validate(&hold, &CTX).unwrap();
    hold.steps[1] = Step::Package(PackageStep {
        action: PackageAction::Unhold,
        name: "openssl".into(),
        from: "x".into(),
        to: None,
        cves: vec![],
    });
    assert_eq!(refuse(&hold), "bad_version");
}

#[test]
fn unit_rules() {
    let mut p = sample();
    p.steps[2] = Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "nginx".into(),
    });
    assert_eq!(refuse(&p), "bad_unit_name");
    p.steps[2] = Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "../x.service".into(),
    });
    assert_eq!(refuse(&p), "bad_unit_name");
    p.steps[2] = Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "getty@tty1.service".into(),
    });
    validate(&p, &CTX).unwrap();
}

#[test]
fn enable_and_disable_parse_but_are_not_l2() {
    // Restart, reload and stop stay.
    for action in [UnitAction::Restart, UnitAction::Reload, UnitAction::Stop] {
        let mut p = sample();
        p.steps[2] = Step::Unit(UnitStep {
            action,
            name: "nginx.service".into(),
        });
        validate(&parse(&bytes_of(&p)).unwrap(), &CTX).unwrap();
    }
    // Enable and disable are still part of the format: they parse, and are
    // then refused with their own code, before the unit name is looked at.
    for (action, word) in [
        (UnitAction::Enable, "enable"),
        (UnitAction::Disable, "disable"),
    ] {
        for name in ["nginx.service", "nginx"] {
            let mut p = sample();
            p.steps[2] = Step::Unit(UnitStep {
                action,
                name: name.into(),
            });
            let b = bytes_of(&p);
            assert!(
                String::from_utf8_lossy(&b).contains(&format!("\"action\":\"{word}\"")),
                "{word}"
            );
            let back = parse(&b).unwrap();
            assert_eq!(back, p);
            let e = validate(&back, &CTX).unwrap_err();
            assert_eq!(
                (e.code, e.step),
                ("unit_action_not_in_level_a", Some(2)),
                "{word}"
            );
        }
    }
}

fn with_file(path: &str) -> Procedure {
    let mut p = sample();
    p.steps.push(Step::File(FileStep {
        path: path.into(),
        before_sha256: None,
        content: "x\n".into(),
    }));
    p
}

#[test]
fn file_rules() {
    validate(&with_file("/etc/nginx/conf.d/security.conf"), &CTX).unwrap();
    for bad in [
        "etc/x",
        "/",
        "/etc//x",
        "/etc/./x",
        "/etc/../shadow",
        "/etc/x/",
        "/etc/x y",
        "/etc/x\n",
        "/etc/x;y",
        "/etc/\u{0430}",
    ] {
        assert_eq!(refuse(&with_file(bad)), "bad_path", "{bad:?}");
    }
    assert_eq!(
        refuse(&with_file("/etc/systemd/system/evil.service")),
        "unit_dir"
    );
    assert_eq!(
        refuse(&with_file("/usr/lib/systemd/system/x.service.d/o.conf")),
        "unit_dir"
    );
    let mut p = with_file("/etc/x");
    if let Some(Step::File(f)) = p.steps.last_mut() {
        f.content = "a".repeat(MAX_FILE_CONTENT + 1);
    }
    assert_eq!(refuse(&p), "file_too_large");
}

fn with_check(c: CheckStep) -> Procedure {
    let mut p = sample();
    p.steps[4] = Step::Check(c);
    p
}

fn empty_check(kind: CheckKind) -> CheckStep {
    CheckStep {
        kind,
        name: None,
        port: None,
        url: None,
        expect: None,
        profile: None,
    }
}

#[test]
fn check_rules() {
    // The removed http kind is refused, whatever its fields.
    let mut c = empty_check(CheckKind::Http);
    c.url = Some("http://127.0.0.1/".into());
    c.expect = Some(200);
    assert_eq!(refuse(&with_check(c)), "http_check_removed");
    assert_eq!(
        refuse(&with_check(empty_check(CheckKind::Http))),
        "http_check_removed"
    );
    // url and expect belong to no other kind.
    let mut c = empty_check(CheckKind::Port);
    c.port = Some(80);
    c.expect = Some(200);
    assert_eq!(refuse(&with_check(c)), "bad_check_fields");

    // config_test names a profile, and nothing else.
    let mut c = empty_check(CheckKind::ConfigTest);
    assert_eq!(refuse(&with_check(c.clone())), "bad_check_fields");
    c.profile = Some("nginx".into());
    validate(&with_check(c.clone()), &CTX).unwrap();
    for good in ["web_1-tls", "0", &"a".repeat(MAX_PROFILE_LEN)] {
        c.profile = Some(good.to_string());
        validate(&with_check(c.clone()), &CTX).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for bad in [
        "",
        "-x",
        "Nginx",
        "a/b",
        "a.b",
        "a b",
        "a@b",
        "a\\x2fb",
        "/usr/sbin/nginx",
        "\u{e9}",
        &"a".repeat(MAX_PROFILE_LEN + 1),
    ] {
        c.profile = Some(bad.to_string());
        assert_eq!(
            refuse(&with_check(c.clone())),
            "bad_healthcheck_profile",
            "{bad:?}"
        );
    }
    c.profile = Some("nginx".into());
    c.name = Some("nginx.service".into());
    assert_eq!(refuse(&with_check(c)), "bad_check_fields");
    // The old program-and-arguments form is not part of the format.
    let mut v = serde_json::to_value(sample()).unwrap();
    v["steps"][4] = serde_json::json!({"op":"check","kind":"config_test",
        "package_binary":"nginx","args":["-t"]});
    assert!(crate::parse(&serde_json::to_vec(&v).unwrap()).is_err());

    let mut c = empty_check(CheckKind::Port);
    c.port = Some(0);
    assert_eq!(refuse(&with_check(c)), "bad_port");

    // A port check alone is refused: anyone may listen there.
    let mut p = sample();
    p.steps
        .retain(|s| !matches!(s, Step::Check(c) if c.kind == CheckKind::UnitActive));
    assert_eq!(refuse(&p), "check_needs_unit_active");
}

#[test]
fn unit_inactive_rules() {
    // A stop, then a check that the unit is stopped: its JSON name.
    let stopped = |name: &str| CheckStep {
        name: Some(name.into()),
        ..empty_check(CheckKind::UnitInactive)
    };
    let mut p = with_check(stopped("legacy-ftp.service"));
    p.steps[2] = Step::Unit(UnitStep {
        action: UnitAction::Stop,
        name: "legacy-ftp.service".into(),
    });
    let back = parse(&bytes_of(&p)).unwrap();
    validate(&back, &CTX).unwrap();
    let v = serde_json::to_value(&back).unwrap();
    assert_eq!(
        v["steps"][4],
        serde_json::json!({"op":"check","kind":"unit_inactive","name":"legacy-ftp.service"})
    );
    // Exactly `name`, a unit name.
    assert_eq!(
        refuse(&with_check(empty_check(CheckKind::UnitInactive))),
        "bad_check_fields"
    );
    let mut c = stopped("legacy-ftp.service");
    c.port = Some(21);
    assert_eq!(refuse(&with_check(c)), "bad_check_fields");
    let mut c = stopped("legacy-ftp.service");
    c.profile = Some("ftp".into());
    assert_eq!(refuse(&with_check(c)), "bad_check_fields");
    assert_eq!(refuse(&with_check(stopped("legacy-ftp"))), "bad_unit_name");
    // Not both checks on one unit, in either order (sample() checks
    // nginx.service active at step 3).
    let mut p = with_check(stopped("nginx.service"));
    let e = validate(&p, &CTX).unwrap_err();
    assert_eq!((e.code, e.step), ("unit_active_and_inactive", Some(4)));
    p.steps.swap(3, 4);
    let e = validate(&p, &CTX).unwrap_err();
    assert_eq!((e.code, e.step), ("unit_active_and_inactive", Some(3)));
    // A port check still needs unit_active: unit_inactive does not count.
    let mut p = sample();
    p.steps[3] = Step::Check(stopped("nginx.service"));
    assert_eq!(refuse(&p), "check_needs_unit_active");
}

#[test]
fn health_check_profiles_once_each() {
    let cfg = |profile: &str| {
        Step::Check(CheckStep {
            profile: Some(profile.into()),
            ..empty_check(CheckKind::ConfigTest)
        })
    };
    // Distinct profiles pass.
    let mut p = sample();
    p.steps.push(cfg("nginx"));
    p.steps.push(cfg("web_1-tls"));
    validate(&p, &CTX).unwrap();
    // The same profile twice is refused at the second one.
    p.steps.push(cfg("nginx"));
    let e = validate(&p, &CTX).unwrap_err();
    assert_eq!((e.code, e.step), ("duplicate_health_check", Some(7)));
    // Also when the two are next to each other.
    let mut p = sample();
    p.steps.push(cfg("db"));
    p.steps.push(cfg("db"));
    let e = validate(&p, &CTX).unwrap_err();
    assert_eq!((e.code, e.step), ("duplicate_health_check", Some(6)));
    // Up to MAX_HEALTH_CHECKS distinct profiles, and no more.
    let mut p = sample();
    for k in 0..MAX_HEALTH_CHECKS {
        p.steps.push(cfg(&format!("p{k}")));
    }
    validate(&p, &CTX).unwrap();
    p.steps.push(cfg("one_more"));
    let e = validate(&p, &CTX).unwrap_err();
    assert_eq!(
        (e.code, e.step),
        ("too_many_health_checks", Some(5 + MAX_HEALTH_CHECKS))
    );
}

fn sha_of(n: usize) -> String {
    format!("sha256:{n:064x}")
}

/// A valid script step with `n` data sections of 100 bytes each.
fn script_step(n: usize) -> ScriptStep {
    ScriptStep {
        canon_version: LEVEL_B_CANON_VERSION.to_string(),
        canon_sha256: format!("sha256:{}", "b".repeat(64)),
        canon_bytes: 200,
        human_sha256: format!("sha256:{}", "c".repeat(64)),
        human_bytes: 180,
        data: (1..=n)
            .map(|k| DataRef {
                name: format!("d{k}"),
                sha256: sha_of(k),
                bytes: 100,
            })
            .collect(),
    }
}

fn with_scripts(steps: Vec<ScriptStep>) -> Procedure {
    let mut p = sample();
    p.steps.extend(steps.into_iter().map(Step::LevelB));
    p
}

fn refuse_script(s: ScriptStep) -> &'static str {
    refuse(&with_scripts(vec![s]))
}

#[test]
fn script_step_rules() {
    validate(&with_scripts(vec![script_step(0)]), &CTX).unwrap();
    validate(&with_scripts(vec![script_step(3)]), &CTX).unwrap();
    // The JSON names of the fields.
    let b = String::from_utf8(bytes_of(&with_scripts(vec![script_step(1)]))).unwrap();
    assert!(b.contains("{\"canon_bytes\":200,\"canon_sha256\":\"sha256:bbbb"));
    assert!(b.contains(
        "\"canon_version\":\"level-b-canon/1\",\"data\":[{\"bytes\":100,\"name\":\"d1\","
    ));
    assert!(b.contains("\"human_bytes\":180,\"human_sha256\":\"sha256:cccc"));
    assert!(!b.contains("written"));

    // Another version, and the tag of before the rename: refused.
    for v in [
        "level-b-canon/2",
        "l3-canon/1",
        "Level-B-canon/1",
        "level-b-canon/1 ",
    ] {
        let mut s = script_step(0);
        s.canon_version = v.into();
        assert_eq!(refuse_script(s), "bad_canon_version", "{v}");
    }
    let mut s = script_step(0);
    s.canon_sha256 = "b".repeat(64);
    assert_eq!(refuse_script(s), "bad_canon_sha256");
    let mut s = script_step(0);
    s.human_sha256 = format!("sha256:{}", "C".repeat(64));
    assert_eq!(refuse_script(s), "bad_human_sha256");
    let mut s = script_step(2);
    s.data[1].sha256 = "sha256:00".into();
    assert_eq!(refuse_script(s), "bad_data_sha256");

    // Sizes.
    for (bytes, ok) in [(0, false), (1, true), (MAX_SCRIPT_BYTES as u64, true)] {
        let mut s = script_step(0);
        s.canon_bytes = bytes;
        let p = with_scripts(vec![s]);
        assert_eq!(validate(&p, &CTX).is_ok(), ok, "{bytes}");
    }
    let mut s = script_step(0);
    s.canon_bytes = MAX_SCRIPT_BYTES as u64 + 1;
    assert_eq!(refuse_script(s), "bad_canon_bytes");
    let mut s = script_step(0);
    s.human_bytes = 0;
    assert_eq!(refuse_script(s), "bad_human_bytes");
    let mut s = script_step(0);
    s.human_bytes = MAX_SCRIPT_BYTES as u64 + 1;
    assert_eq!(refuse_script(s), "bad_human_bytes");
    let mut s = script_step(0);
    s.human_bytes = u64::MAX;
    assert_eq!(refuse_script(s), "bad_human_bytes");
    let mut s = script_step(1);
    s.data[0].bytes = 0;
    validate(&with_scripts(vec![s.clone()]), &CTX).unwrap();
    s.data[0].bytes = MAX_DATA_BYTES as u64;
    validate(&with_scripts(vec![s.clone()]), &CTX).unwrap();
    s.data[0].bytes = MAX_DATA_BYTES as u64 + 1;
    assert_eq!(refuse_script(s), "data_section_too_large");
    validate(&with_scripts(vec![script_step(MAX_DATA_SECTIONS)]), &CTX).unwrap();
    assert_eq!(
        refuse_script(script_step(MAX_DATA_SECTIONS + 1)),
        "too_many_data_sections"
    );

    // Names: exactly d1..dn, in order.
    for names in [
        vec!["d2"],
        vec!["d0"],
        vec!["D1"],
        vec!["d01"],
        vec!["d1 "],
        vec![""],
        vec!["d1", "d1"],
        vec!["d2", "d1"],
        vec!["d1", "d3"],
    ] {
        let mut s = script_step(names.len());
        for (d, n) in s.data.iter_mut().zip(&names) {
            d.name = n.to_string();
        }
        assert_eq!(refuse_script(s), "bad_data_name", "{names:?}");
    }

    // No two sections with the same content.
    let mut s = script_step(3);
    s.data[2].sha256 = s.data[0].sha256.clone();
    assert_eq!(refuse_script(s), "duplicate_data_sha256");

    // Refused errors name the step.
    let mut s = script_step(0);
    s.canon_version = String::new();
    let p = with_scripts(vec![script_step(0), s]);
    assert_eq!(
        validate(&p, &CTX).unwrap_err().step,
        Some(p.steps.len() - 1)
    );
}

#[test]
fn script_step_totals() {
    let four = vec![script_step(1); MAX_SCRIPT_STEPS];
    validate(&with_scripts(four.clone()), &CTX).unwrap();
    let mut five = four;
    five.push(script_step(1));
    let p = with_scripts(five);
    let e = validate(&p, &CTX).unwrap_err();
    assert_eq!(e.code, "too_many_level_b_steps");
    assert_eq!(e.step, Some(p.steps.len() - 1));
    assert!(e.detail.contains("use fewer Level-B steps"), "{}", e.detail);

    // A full step: 64 KiB + 64 KiB + 32 x 16 KiB = 640 KiB.
    let full = || {
        let mut s = script_step(MAX_DATA_SECTIONS);
        s.canon_bytes = MAX_SCRIPT_BYTES as u64;
        s.human_bytes = MAX_SCRIPT_BYTES as u64;
        for d in &mut s.data {
            d.bytes = MAX_DATA_BYTES as u64;
        }
        s
    };
    validate(&with_scripts(vec![full()]), &CTX).unwrap();
    let p = with_scripts(vec![full(), full()]);
    let e = validate(&p, &CTX).unwrap_err();
    assert_eq!(e.code, "script_bundle_too_large");
    assert_eq!(e.step, Some(p.steps.len() - 1));
    assert!(e.detail.contains("use fewer Level-B steps"), "{}", e.detail);

    // Exactly at the limit, and one byte over.
    let mut second = full();
    let first_size = 2 * MAX_SCRIPT_BYTES as u64 + (MAX_DATA_SECTIONS * MAX_DATA_BYTES) as u64;
    let left = MAX_SCRIPT_BUNDLE_BYTES - first_size;
    second.data.clear();
    second.canon_bytes = MAX_SCRIPT_BYTES as u64;
    second.human_bytes = MAX_SCRIPT_BYTES as u64;
    let mut rest = left - 2 * MAX_SCRIPT_BYTES as u64;
    let mut k = 0;
    while rest > 0 {
        k += 1;
        let n = rest.min(MAX_DATA_BYTES as u64);
        second.data.push(DataRef {
            name: format!("d{k}"),
            sha256: sha_of(k),
            bytes: n,
        });
        rest -= n;
    }
    validate(&with_scripts(vec![full(), second.clone()]), &CTX).unwrap();
    second.data.push(DataRef {
        name: format!("d{}", k + 1),
        sha256: sha_of(k + 1),
        bytes: 1,
    });
    assert_eq!(
        refuse(&with_scripts(vec![full(), second])),
        "script_bundle_too_large"
    );
}

#[test]
fn healthcheck_unit_names() {
    use crate::{healthcheck_unit_name, parse_healthcheck_unit};
    assert_eq!(
        healthcheck_unit_name("web", false).as_deref(),
        Some("pezate-healthcheck@web.service")
    );
    assert_eq!(
        healthcheck_unit_name("web", true).as_deref(),
        Some("pezate-healthcheck-net@web.service")
    );
    assert_eq!(healthcheck_unit_name("-web", false), None);
    assert_eq!(healthcheck_unit_name("a.b", true), None);
    for net in [false, true] {
        let u = healthcheck_unit_name("db_2", net).unwrap();
        assert_eq!(parse_healthcheck_unit(&u), Some(("db_2", net)));
        check_unit_name(&u).unwrap();
    }
    for bad in [
        "pezate-healthcheck@.service",
        "pezate-healthcheck@-x.service",
        "pezate-healthcheck@web.socket",
        "pezate-healthcheck@web",
        "pezate-healthcheck-netx@web.service",
        "pezate-healthcheckweb.service",
        "xpezate-healthcheck@web.service",
        "pezate-healthcheck@A.service",
        "pezate-rollback@web.service",
        "nginx.service",
    ] {
        assert_eq!(parse_healthcheck_unit(bad), None, "{bad}");
    }
}

/// The default health checks are not part of the format: a field that
/// tries to skip, shorten or narrow them is an unknown field, anywhere.
#[test]
fn fields_weakening_the_default_checks_are_refused() {
    let base: serde_json::Value = serde_json::from_slice(&bytes_of(&sample())).unwrap();
    // The sample parses, with its package step at 1 and a check at 3.
    assert!(parse(&serde_json::to_vec(&base).unwrap()).is_ok());
    assert_eq!(base["steps"][1]["op"], "package");
    assert_eq!(base["steps"][3]["op"], "check");
    let fields = [
        ("skip_defaults", serde_json::json!(true)),
        ("settle", serde_json::json!("1s")),
        ("ignore_ports", serde_json::json!([22])),
        ("ignore_units", serde_json::json!(["nginx.service"])),
        ("default_checks", serde_json::json!(false)),
    ];
    for (key, value) in &fields {
        for at in ["procedure", "check", "package"] {
            let mut v = base.clone();
            let target = match at {
                "procedure" => &mut v,
                "check" => &mut v["steps"][3],
                _ => &mut v["steps"][1],
            };
            target
                .as_object_mut()
                .unwrap()
                .insert((*key).to_string(), value.clone());
            let e = parse(&serde_json::to_vec(&v).unwrap()).unwrap_err();
            assert_eq!(e.code, "bad_json", "{key} on the {at}");
        }
    }
}

#[test]
fn stream_hash_matches_hash_bytes() {
    assert_eq!(
        hash_bytes(b"abc"),
        "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let data: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let mut h = StreamHash::new();
    for piece in data.chunks(7) {
        h.update(piece);
    }
    assert_eq!(h.finish(), hash_bytes(&data));
}

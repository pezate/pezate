// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the merge and the machine writer. Synthetic configurations
//! and answers only.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pezate_config::{parse_for, Config, RollbackMode, SecondSigner};
use pezate_pkgver::Format;

use crate::table::{Field, Mark};
use crate::{apply, codes, read, write_toml, Change, Inventory, Op, Proposal, Value};
use crate::{SCHEMA, SETUP_HEADER};

/// A configuration that sets something in every table, so the writer is
/// exercised on every key.
const FULL: &str = r#"
[approval]
mode = "manual"
signers = "/etc/pezate/signers.d/"
second_signer = "same"

[allow]
packages = ["openssl", "apache2"]
packages_all_security = false
units = ["apache2.service"]
file_paths = ["/etc/apache2/apache2.conf"]
sshd_options = ["PermitRootLogin"]
sysctl_keys = []
modules_block = ["sctp"]

[level_b]
enabled = true
sources = "/etc/pezate/sources.d/"

[snapshot]
backend = "snapper"
config = "root"
retain_days = 7

[rollback]
mode = "auto"

[healthcheck]
second_check_after = "5m"
profiles = ["base", "web"]
net_profiles = ["web"]
settle = 60
ignore_ports = [9100, 22]
ignore_units = ["zz.service", "aa.service"]

[ai]
provider = "openai"
endpoint = "https://ai.example.invalid/v1"
model = "model-\"q\"\\x"
auditor_model = ""
timeout_sec = 30
retries = 2

[scan]
paths = ["/usr/bin", "/home/*/bin"]

[notify]
email = "ops@example.invalid"
journal = true
spool = false
webhook = true
allowed_hosts = ["hooks.example.invalid", "fd00::5", "10.0.0.5"]
allow_private = true
timeout_sec = 10
retries = 3
max_per_hour = 30
format = "slack"
include = ["cves", "packages"]

[repositories]
official = ["deb.debian.org_debian"]
custom_packages = "refuse"

[host]
protection_level = "PL1"
"#;

fn full() -> Config {
    parse_for(FULL.as_bytes(), Format::Deb).unwrap()
}

fn empty() -> Config {
    parse_for(b"", Format::Deb).unwrap()
}

fn inventory() -> Inventory {
    Inventory {
        packages: ["nginx", "openssl", "apache2", "curl"]
            .map(String::from)
            .into(),
        units: [
            "nginx.service",
            "auditd.service",
            "cron.service",
            "graphical.target",
        ]
        .map(String::from)
        .into(),
        ports: [80, 443, 8080].into(),
        snapper_configs: ["root", "home"].map(String::from).into(),
        // "Web" is a file on the host whose name the configuration's
        // validation refuses.
        healthcheck_profiles: ["base", "web", "db", "Web", "spare"]
            .map(String::from)
            .into(),
    }
}

fn ch(field: Field, op: Op, value: Value) -> Change {
    Change {
        field,
        op,
        value,
        reason: "Found on the host.".into(),
    }
}

fn name(s: &str) -> Value {
    Value::Name(s.into())
}

#[test]
fn the_writer_round_trips_every_key() {
    for config in [full(), empty()] {
        let text = write_toml(&config).unwrap();
        assert!(text.starts_with(SETUP_HEADER));
        assert!(text.is_ascii());
        let back = parse_for(text.as_bytes(), Format::Deb).unwrap();
        assert_eq!(back, config);
        // Deterministic: the same configuration, the same bytes.
        assert_eq!(write_toml(&back).unwrap(), text);
    }
}

#[test]
fn the_writer_round_trips_the_packaged_example() {
    let example = include_str!("../../../packaging/pezate.toml.example");
    for format in [Format::Deb, Format::Rpm] {
        let config = parse_for(example.as_bytes(), format).unwrap();
        let text = write_toml(&config).unwrap();
        assert_eq!(parse_for(text.as_bytes(), format).unwrap(), config);
    }
}

/// What setup writes for a file with no `[ai] timeout_sec` (a fresh
/// host's example) is the default of the one constant the planner uses.
#[test]
fn the_writer_writes_the_default_ai_timeout() {
    let example = include_str!("../../../packaging/pezate.toml.example");
    let config = parse_for(example.as_bytes(), Format::Deb).unwrap();
    let text = write_toml(&config).unwrap();
    let want = format!("timeout_sec = {}", pezate_config::AI_TIMEOUT_DEFAULT_SECS);
    let ai = text.split("\n[ai]\n").nth(1).unwrap();
    let ai = ai.split("\n[").next().unwrap();
    assert!(ai.lines().any(|l| l == want), "{ai}");
    assert_eq!(pezate_config::AI_TIMEOUT_DEFAULT_SECS, 180);
}

#[test]
fn the_writer_escapes_what_is_not_printable_ascii() {
    let mut config = empty();
    config.notify.email = "a\"b\\c".into();
    config.ai.model = "m\u{e9}\u{1f600}".into();
    let text = write_toml(&config).unwrap();
    assert!(text.contains(r#"email = "a\"b\\c""#));
    assert!(text.contains(r#"model = "m\u00E9\U0001F600""#));
    assert!(text.is_ascii());
    // The writer writes what it is given; whether it is valid stays the
    // validation's job.
    let back = toml_value(&text, "notify", "email");
    assert_eq!(back, "a\"b\\c");
}

fn toml_value(text: &str, table: &str, key: &str) -> String {
    let t: toml::Table = toml::from_str(text).unwrap();
    t[table][key].as_str().unwrap().to_string()
}

#[test]
fn the_writer_refuses_an_invalid_protection_level() {
    let config = parse_for(b"[host]\nprotection_level = \"pl1\"\n", Format::Deb).unwrap();
    let e = write_toml(&config).unwrap_err();
    assert_eq!(e.code, codes::BASE_NOT_WRITABLE);
    assert_eq!(e.field, Some("host.protection_level"));
    let e = apply(&config, &[], &inventory(), Format::Deb).unwrap_err();
    assert_eq!(e.code, codes::BASE_NOT_WRITABLE);
}

#[test]
fn applies_a_proposal_and_marks_each_change() {
    let base = full();
    let changes = vec![
        ch(Field::AllowPackages, Op::Add, name("nginx")),
        ch(Field::AllowPackages, Op::Remove, name("apache2")),
        ch(Field::AllowPackagesAllSecurity, Op::Set, Value::Bool(true)),
        ch(Field::AllowUnits, Op::Add, name("nginx.service")),
        ch(Field::AllowUnits, Op::Remove, name("apache2.service")),
        ch(
            Field::AllowSysctlKeys,
            Op::Add,
            name("kernel.unprivileged_bpf_disabled"),
        ),
        ch(Field::AllowModulesBlock, Op::Add, name("dccp")),
        ch(Field::LevelBEnabled, Op::Set, Value::Bool(false)),
        ch(Field::ApprovalSecondSigner, Op::Set, name("other")),
        ch(Field::RollbackMode, Op::Set, name("manual")),
        ch(Field::SnapshotConfig, Op::Set, name("home")),
        ch(Field::SnapshotRetainDays, Op::Set, Value::Number(3)),
        ch(Field::HealthcheckIgnorePorts, Op::Add, Value::Number(80)),
        ch(Field::HealthcheckIgnorePorts, Op::Remove, Value::Number(22)),
        ch(Field::HealthcheckIgnoreUnits, Op::Add, name("cron.service")),
        ch(Field::HealthcheckNetProfiles, Op::Add, name("db")),
        ch(Field::HealthcheckProfiles, Op::Add, name("db")),
        ch(Field::HealthcheckProfiles, Op::Remove, name("base")),
        ch(Field::HealthcheckSettle, Op::Set, Value::Number(30)),
        ch(
            Field::HealthcheckSecondCheckAfter,
            Op::Set,
            Value::Number(600),
        ),
    ];
    let m = apply(&base, &changes, &inventory(), Format::Deb).unwrap();
    let c = &m.config;
    assert_eq!(c.allow.packages, ["openssl", "nginx"]);
    assert!(c.allow.packages_all_security);
    assert_eq!(c.allow.units, ["nginx.service"]);
    assert_eq!(c.allow.sysctl_keys, ["kernel.unprivileged_bpf_disabled"]);
    assert_eq!(c.allow.modules_block, ["sctp", "dccp"]);
    assert!(!c.level_b.enabled);
    assert_eq!(c.approval.second_signer, SecondSigner::Other);
    assert_eq!(c.rollback.mode, RollbackMode::Manual);
    assert_eq!(c.snapshot.config, "home");
    assert_eq!(c.snapshot.retain_days, 3);
    assert_eq!(c.healthcheck.ignore_ports, [80, 9100]);
    assert_eq!(
        c.healthcheck.ignore_units,
        ["aa.service", "cron.service", "zz.service"]
    );
    let profiles: Vec<(&str, bool)> = c
        .healthcheck
        .profiles
        .iter()
        .map(|p| (p.name.as_str(), p.net))
        .collect();
    assert_eq!(profiles, [("web", true), ("db", true)]);
    assert_eq!(c.healthcheck.settle, 30);
    assert_eq!(c.healthcheck.second_check_after, 600);
    // Untouched settings stay as they were.
    assert_eq!(c.ai, base.ai);
    assert_eq!(c.notify, base.notify);
    assert_eq!(c.allow.file_paths, base.allow.file_paths);
    assert_eq!(c.host, base.host);
    assert_eq!(c.repositories, base.repositories);
    // The text is what the configuration reads back from.
    assert_eq!(parse_for(m.toml.as_bytes(), Format::Deb).unwrap(), m.config);

    let marks: Vec<(usize, Option<Mark>)> = m.applied.iter().map(|a| (a.index, a.mark)).collect();
    assert_eq!(
        marks,
        [
            (0, Some(Mark::Widen)),
            (1, Some(Mark::Remove)),
            (2, Some(Mark::Widen)),
            (3, Some(Mark::Widen)),
            (4, Some(Mark::Remove)),
            (5, Some(Mark::Widen)),
            (6, Some(Mark::Widen)),
            (7, Some(Mark::Narrow)),
            (8, None),
            (9, Some(Mark::Lower)),
            (10, Some(Mark::Lower)),
            (11, Some(Mark::Lower)),
            (12, Some(Mark::Lower)),
            (13, Some(Mark::Remove)),
            (14, Some(Mark::Lower)),
            (15, Some(Mark::Widen)),
            (16, Some(Mark::Widen)),
            (17, Some(Mark::Lower)),
            (18, Some(Mark::Lower)),
            (19, None),
        ]
    );
    assert!(m.applied[8].chosen_by_default());
    assert!(!m.applied[0].chosen_by_default());
}

#[test]
fn strengthening_changes_are_not_marked() {
    let mut base = empty();
    base.level_b.enabled = false;
    base.allow.packages_all_security = true;
    base.rollback.mode = RollbackMode::Manual;
    base.snapshot.retain_days = 3;
    let changes = [
        ch(Field::LevelBEnabled, Op::Set, Value::Bool(true)),
        ch(Field::AllowPackagesAllSecurity, Op::Set, Value::Bool(false)),
        ch(Field::RollbackMode, Op::Set, name("auto")),
        ch(Field::SnapshotRetainDays, Op::Set, Value::Number(6)),
        ch(Field::HealthcheckSettle, Op::Set, Value::Number(120)),
    ];
    let m = apply(&base, &changes, &inventory(), Format::Deb).unwrap();
    let marks: Vec<Option<Mark>> = m.applied.iter().map(|a| a.mark).collect();
    assert_eq!(marks, [None, Some(Mark::Narrow), None, None, None]);
}

#[test]
fn applying_the_same_proposal_twice_changes_nothing_the_second_time() {
    let text = format!(
        r#"{{"schema":"{SCHEMA}","kind":"propose","summary":"Web server.","changes":[
        {{"field":"allow.packages","op":"add","value":"nginx","reason":"Installed."}},
        {{"field":"allow.packages","op":"remove","value":"apache2","reason":"Replaced."}},
        {{"field":"allow.units","op":"add","value":"nginx.service","reason":"Enabled."}},
        {{"field":"healthcheck.ignore_ports","op":"add","value":8080,"reason":"Test port."}},
        {{"field":"healthcheck.profiles","op":"add","value":"db","reason":"Database."}},
        {{"field":"healthcheck.net_profiles","op":"add","value":"db","reason":"Database."}},
        {{"field":"snapshot.retain_days","op":"set","value":5,"reason":"Room."}},
        {{"field":"approval.second_signer","op":"set","value":"other","reason":"Two people."}}
        ]}}"#
    );
    let Proposal::Propose(p) = read(text.as_bytes()).unwrap() else {
        panic!()
    };
    let first = apply(&full(), &p.changes, &inventory(), Format::Deb).unwrap();
    assert_eq!(first.applied.len(), p.changes.len());
    let second = apply(&first.config, &p.changes, &inventory(), Format::Deb).unwrap();
    assert!(second.unchanged());
    assert_eq!(second.config, first.config);
    assert_eq!(second.toml, first.toml);
}

#[test]
fn no_changes_write_the_same_configuration() {
    let base = full();
    let m = apply(&base, &[], &inventory(), Format::Deb).unwrap();
    assert!(m.unchanged());
    assert_eq!(m.config, base);
}

#[test]
fn a_change_already_in_effect_is_not_listed() {
    let base = full();
    let changes = [
        ch(Field::AllowPackages, Op::Add, name("openssl")),
        ch(Field::AllowPackages, Op::Remove, name("curl")),
        ch(Field::SnapshotRetainDays, Op::Set, Value::Number(7)),
        ch(Field::HealthcheckNetProfiles, Op::Add, name("web")),
        ch(Field::HealthcheckNetProfiles, Op::Remove, name("base")),
        ch(
            Field::HealthcheckIgnorePorts,
            Op::Remove,
            Value::Number(443),
        ),
    ];
    let m = apply(&base, &changes, &inventory(), Format::Deb).unwrap();
    assert!(m.unchanged());
    assert_eq!(m.config, base);
}

/// Names the AI adds must be among what the machine found on the host.
#[test]
fn refuses_names_not_found_on_the_host() {
    let base = full();
    for c in [
        ch(Field::AllowPackages, Op::Add, name("not-installed")),
        ch(Field::AllowUnits, Op::Add, name("ghost.service")),
        ch(
            Field::HealthcheckIgnoreUnits,
            Op::Add,
            name("ghost.service"),
        ),
        ch(Field::HealthcheckIgnorePorts, Op::Add, Value::Number(5432)),
        ch(Field::SnapshotConfig, Op::Set, name("srv")),
    ] {
        let field = c.field.as_str();
        let changes = [ch(Field::AllowPackages, Op::Add, name("nginx")), c];
        let e = apply(&base, &changes, &inventory(), Format::Deb).unwrap_err();
        assert_eq!(e.code, codes::NOT_IN_INVENTORY, "{field}");
        assert_eq!((e.field, e.index), (Some(field), Some(1)));
    }
    // Removing does not need the name to be on the host.
    let changes = [ch(Field::AllowPackages, Op::Remove, name("gone"))];
    assert!(apply(&base, &changes, &inventory(), Format::Deb).is_ok());
}

/// The merged configuration goes through the validation of a
/// hand-written file, with its codes, and a failure applies nothing.
#[test]
fn the_merge_is_all_or_nothing_with_the_configurations_codes() {
    let base = full();
    let good = ch(Field::AllowPackages, Op::Add, name("nginx"));
    let cases = [
        // In the inventory, but the unit policy refuses it.
        (
            ch(Field::AllowUnits, Op::Add, name("auditd.service")),
            "unit_refused",
            "allow.units",
        ),
        (
            ch(Field::AllowUnits, Op::Add, name("graphical.target")),
            "unit_refused",
            "allow.units",
        ),
        (
            ch(Field::AllowSshdOptions, Op::Add, name("NotAnOption")),
            "not_in_fixed_table",
            "allow.sshd_options",
        ),
        (
            ch(Field::AllowModulesBlock, Op::Add, name("ext4")),
            "not_in_fixed_table",
            "allow.modules_block",
        ),
        (
            ch(Field::HealthcheckProfiles, Op::Add, name("Web")),
            "bad_healthcheck_profile",
            "healthcheck.profiles",
        ),
        (
            ch(Field::HealthcheckNetProfiles, Op::Add, name("spare")),
            "net_profile_not_listed",
            "healthcheck.net_profiles",
        ),
    ];
    for (bad, code, field) in cases {
        let changes = [good.clone(), bad];
        let e = apply(&base, &changes, &inventory(), Format::Deb).unwrap_err();
        assert_eq!((e.code, e.field), (code, Some(field)));
    }
    // A package name valid for rpm but not for deb.
    let mut inv = inventory();
    inv.packages.insert("Upper_Case".into());
    let changes = [
        good.clone(),
        ch(Field::AllowPackages, Op::Add, name("Upper_Case")),
    ];
    let e = apply(&base, &changes, &inv, Format::Deb).unwrap_err();
    assert_eq!(
        (e.code, e.field),
        ("bad_package_name", Some("allow.packages"))
    );
    let rpm_base = parse_for(b"", Format::Rpm).unwrap();
    assert!(apply(&rpm_base, &changes, &inv, Format::Rpm).is_ok());
    // The base is not touched by a failed merge (it is borrowed, and no
    // configuration comes back).
    assert_eq!(base, full());
}

#[test]
fn the_merge_checks_changes_built_by_a_caller_again() {
    let base = full();
    let cases = [
        (
            ch(Field::AllowPackages, Op::Set, name("nginx")),
            codes::BAD_OP,
        ),
        (
            ch(Field::LevelBEnabled, Op::Set, name("true")),
            codes::BAD_VALUE,
        ),
        (
            ch(Field::SnapshotRetainDays, Op::Set, Value::Number(0)),
            codes::BAD_VALUE,
        ),
        (
            ch(Field::SnapshotRetainDays, Op::Set, Value::Number(8)),
            codes::BAD_VALUE,
        ),
        (
            ch(
                Field::HealthcheckIgnorePorts,
                Op::Add,
                Value::Number(70_000),
            ),
            codes::BAD_VALUE,
        ),
        (
            ch(Field::AllowPackages, Op::Add, name("a\u{202e}b")),
            codes::BAD_VALUE,
        ),
        (
            ch(Field::ApprovalSecondSigner, Op::Set, name("same")),
            codes::WEAKENING,
        ),
        (
            ch(Field::RollbackMode, Op::Set, name("off")),
            codes::BAD_VALUE,
        ),
    ];
    for (c, code) in cases {
        let e = apply(&base, std::slice::from_ref(&c), &inventory(), Format::Deb).unwrap_err();
        assert_eq!((e.code, e.index), (code, Some(0)), "{c:?}");
    }
    let mut c = ch(Field::AllowPackages, Op::Add, name("nginx"));
    c.reason = "\u{1b}[2J".into();
    assert_eq!(
        apply(&base, &[c], &inventory(), Format::Deb)
            .unwrap_err()
            .code,
        codes::TEXT_CHAR
    );
    let twice = [
        ch(Field::AllowPackages, Op::Add, name("nginx")),
        ch(Field::AllowPackages, Op::Add, name("nginx")),
    ];
    assert_eq!(
        apply(&base, &twice, &inventory(), Format::Deb)
            .unwrap_err()
            .code,
        codes::DUPLICATE_CHANGE
    );
    let both = [
        ch(Field::AllowPackages, Op::Add, name("nginx")),
        ch(Field::AllowPackages, Op::Remove, name("nginx")),
    ];
    assert_eq!(
        apply(&base, &both, &inventory(), Format::Deb)
            .unwrap_err()
            .code,
        codes::CONFLICTING_CHANGE
    );
    let many: Vec<Change> = (0..=crate::MAX_CHANGES)
        .map(|i| ch(Field::AllowPackages, Op::Remove, name(&format!("p{i}"))))
        .collect();
    assert_eq!(
        apply(&base, &many, &inventory(), Format::Deb)
            .unwrap_err()
            .code,
        codes::CHANGES_COUNT
    );
}

/// A subset of the changes (the person chose only some) merges on its
/// own and goes through the same checks.
#[test]
fn a_chosen_subset_is_merged_on_its_own() {
    let base = full();
    let all = [
        ch(Field::AllowPackages, Op::Add, name("nginx")),
        ch(Field::AllowUnits, Op::Add, name("nginx.service")),
    ];
    let m = apply(&base, &all[1..], &inventory(), Format::Deb).unwrap();
    assert_eq!(m.applied.len(), 1);
    assert_eq!(m.applied[0].index, 0);
    assert_eq!(m.config.allow.packages, base.allow.packages);
    assert_eq!(m.config.allow.units, ["apache2.service", "nginx.service"]);
}

#[test]
fn the_merged_text_holds_no_secret_and_keeps_the_kept_fields() {
    let base = full();
    let m = apply(
        &base,
        &[ch(Field::AllowPackages, Op::Add, name("nginx"))],
        &inventory(),
        Format::Deb,
    )
    .unwrap();
    assert!(m
        .toml
        .contains("endpoint = \"https://ai.example.invalid/v1\""));
    assert!(m.toml.contains("protection_level = \"PL1\""));
    assert!(m.toml.contains("\"/etc/apache2/apache2.conf\""));
    assert!(!m.toml.contains("slack_webhook"));
    assert!(!m.toml.contains("Found on the host."));
}

#[test]
fn the_writer_round_trips_the_language() {
    let cases: [(&[u8], &str, Option<&str>); 3] = [
        (b"", "en", None),
        (b"[ai]\nlanguage = \"de\"\n", "de", None),
        (
            b"[ai]\nlanguage = \"other\"\nlanguage_name = \"Euskara\"\n",
            "other",
            Some("Euskara"),
        ),
    ];
    for (input, language, name) in cases {
        let config = parse_for(input, Format::Deb).unwrap();
        assert_eq!(config.ai.language, language);
        assert_eq!(config.ai.language_name.as_deref(), name);
        let text = write_toml(&config).unwrap();
        assert!(text.contains(&format!("language = \"{language}\"\n")));
        assert_eq!(text.contains("language_name = "), name.is_some());
        let back = parse_for(text.as_bytes(), Format::Deb).unwrap();
        assert_eq!(back, config);
        assert_eq!(
            pezate_config::ai::language(&back.ai),
            pezate_config::ai::language(&config.ai)
        );
        // A merge keeps the language as it was.
        let m = apply(
            &config,
            &[ch(Field::AllowPackages, Op::Add, name_value("nginx"))],
            &inventory(),
            Format::Deb,
        )
        .unwrap();
        assert_eq!(m.config.ai.language, language);
        assert_eq!(m.config.ai.language_name.as_deref(), name);
    }
}

fn name_value(s: &str) -> Value {
    Value::Name(s.into())
}

#[test]
fn adding_a_health_check_profile_or_its_network_widens() {
    let base = full();
    let cases = [
        (
            ch(Field::HealthcheckProfiles, Op::Add, name("db")),
            Mark::Widen,
        ),
        (
            ch(Field::HealthcheckNetProfiles, Op::Add, name("base")),
            Mark::Widen,
        ),
        (
            ch(Field::HealthcheckProfiles, Op::Remove, name("base")),
            Mark::Lower,
        ),
        (
            ch(Field::HealthcheckNetProfiles, Op::Remove, name("web")),
            Mark::Lower,
        ),
    ];
    for (c, mark) in cases {
        let m = apply(&base, std::slice::from_ref(&c), &inventory(), Format::Deb).unwrap();
        assert_eq!(m.applied.len(), 1, "{c:?}");
        assert_eq!(m.applied[0].mark, Some(mark), "{c:?}");
        assert!(!m.applied[0].chosen_by_default(), "{c:?}");
    }
}

#[test]
fn a_health_check_profile_not_on_the_host_is_refused() {
    let base = full();
    for field in [Field::HealthcheckProfiles, Field::HealthcheckNetProfiles] {
        let e = apply(
            &base,
            &[ch(field, Op::Add, name("absent"))],
            &inventory(),
            Format::Deb,
        )
        .unwrap_err();
        assert_eq!(
            (e.code, e.field, e.index),
            (codes::NOT_IN_INVENTORY, Some(field.as_str()), Some(0))
        );
    }
    // A profile listed in the configuration but no longer on the host
    // may be taken out, and its network flag too.
    let mut inv = inventory();
    inv.healthcheck_profiles.clear();
    let changes = [
        ch(Field::HealthcheckNetProfiles, Op::Remove, name("web")),
        ch(Field::HealthcheckProfiles, Op::Remove, name("base")),
    ];
    let m = apply(&base, &changes, &inv, Format::Deb).unwrap();
    assert_eq!(m.applied.len(), 2);
    // An empty inventory refuses every add of a host name.
    let adds = [
        ch(Field::AllowPackages, Op::Add, name("nginx")),
        ch(Field::AllowUnits, Op::Add, name("nginx.service")),
        ch(Field::HealthcheckIgnoreUnits, Op::Add, name("cron.service")),
        ch(Field::HealthcheckIgnorePorts, Op::Add, Value::Number(80)),
        ch(Field::SnapshotConfig, Op::Set, name("home")),
        ch(Field::HealthcheckProfiles, Op::Add, name("db")),
        ch(Field::HealthcheckNetProfiles, Op::Add, name("base")),
    ];
    for c in adds {
        let e = apply(
            &base,
            std::slice::from_ref(&c),
            &Inventory::default(),
            Format::Deb,
        )
        .unwrap_err();
        assert_eq!(e.code, codes::NOT_IN_INVENTORY, "{c:?}");
    }
}

/// One change for every proposable field, each making a difference to
/// [`full`].
fn one_change_per_field() -> Vec<Change> {
    crate::table::FIELDS
        .iter()
        .map(|&f| match f {
            Field::AllowPackages => ch(f, Op::Add, name("nginx")),
            Field::AllowPackagesAllSecurity => ch(f, Op::Set, Value::Bool(true)),
            Field::AllowUnits => ch(f, Op::Add, name("nginx.service")),
            Field::AllowSshdOptions => ch(f, Op::Remove, name("PermitRootLogin")),
            Field::AllowSysctlKeys => ch(f, Op::Add, name("kernel.unprivileged_bpf_disabled")),
            Field::AllowModulesBlock => ch(f, Op::Add, name("dccp")),
            Field::LevelBEnabled => ch(f, Op::Set, Value::Bool(false)),
            Field::ApprovalSecondSigner => ch(f, Op::Set, name("other")),
            Field::RollbackMode => ch(f, Op::Set, name("manual")),
            Field::SnapshotConfig => ch(f, Op::Set, name("home")),
            Field::SnapshotRetainDays => ch(f, Op::Set, Value::Number(5)),
            Field::HealthcheckIgnorePorts => ch(f, Op::Add, Value::Number(80)),
            Field::HealthcheckIgnoreUnits => ch(f, Op::Add, name("cron.service")),
            Field::HealthcheckProfiles => ch(f, Op::Add, name("db")),
            Field::HealthcheckNetProfiles => ch(f, Op::Add, name("db")),
            Field::HealthcheckSettle => ch(f, Op::Set, Value::Number(30)),
            Field::HealthcheckSecondCheckAfter => ch(f, Op::Set, Value::Number(600)),
        })
        .collect()
}

#[test]
fn the_merge_never_changes_the_ai_table() {
    let base = full();
    let all = one_change_per_field();
    // Every field at once, and each field on its own.
    let m = apply(&base, &all, &inventory(), Format::Deb).unwrap();
    assert_eq!(m.applied.len(), crate::table::FIELDS.len());
    assert_eq!(m.config.ai, base.ai);
    for c in &all {
        let deps: Vec<Change> = if c.field == Field::HealthcheckNetProfiles {
            vec![
                ch(Field::HealthcheckProfiles, Op::Add, name("db")),
                c.clone(),
            ]
        } else {
            vec![c.clone()]
        };
        let m = apply(&base, &deps, &inventory(), Format::Deb).unwrap();
        assert!(!m.unchanged(), "{c:?}");
        assert_eq!(m.config.ai, base.ai, "{c:?}");
    }
    // No proposable field is a key of `[ai]`.
    for f in crate::table::FIELDS {
        assert!(!f.as_str().starts_with("ai."), "{f:?}");
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use pezate_config::{
    webhook, AiProvider, CustomPackages, HealthcheckProfile, Mode, NotifyFormat, NotifyInclude,
    ProtectionLevel, RollbackMode, SecondSigner, SnapshotBackend,
};

fn defaults() -> Config {
    pezate_config::parse(b"").unwrap()
}

fn d(b: &Config, a: &Config) -> Diff {
    diff(Some(b), a).unwrap()
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn text(v: &str) -> Option<Value> {
    Some(Value::Text(v.to_owned()))
}

/// The only change of `diff(b, a)`.
fn only(b: &Config, a: &Config) -> Change {
    let mut c = d(b, a).changes;
    assert_eq!(c.len(), 1, "{c:?}");
    c.remove(0)
}

#[test]
fn identical_configs_give_an_empty_diff() {
    let mut c = defaults();
    c.allow.packages = s(&["nginx", "openssl"]);
    c.ai.endpoint = Some("https://ai.example/v1".into());
    let r = d(&c, &c.clone());
    assert!(r.is_empty());
    assert_eq!(r.current, Current::Present);
    assert_eq!(r.to_text(), "No changes.\n");
    let j: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    assert_eq!(j["changes"], serde_json::json!([]));
    assert_eq!(j["marked"], 0);
}

#[test]
fn a_missing_current_config_is_compared_with_the_defaults() {
    let r = diff(None, &defaults()).unwrap();
    assert!(r.is_empty());
    assert_eq!(r.current, Current::Missing);
    assert_eq!(
        r.to_text(),
        format!("{}\n{}\n", render::MISSING, render::NO_CHANGES)
    );

    let mut a = defaults();
    a.allow.packages = s(&["nginx"]);
    let r = diff(None, &a).unwrap();
    assert_eq!(r.current, Current::Missing);
    assert_eq!(
        r.changes,
        vec![Change {
            key: "allow.packages",
            op: Op::Add,
            before: None,
            after: text("nginx"),
            mark: Some(Mark::Widen),
        }]
    );
    assert!(r.to_text().starts_with(render::MISSING));
    let j: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    assert_eq!(j["current"], "missing");
}

#[test]
fn every_mark_and_plain() {
    let b = defaults();

    let mut a = b.clone();
    a.allow.units = s(&["nginx.service"]);
    assert_eq!(only(&b, &a).mark, Some(Mark::Widen));
    // ... and taking it out again.
    let c = only(&a, &b);
    assert_eq!((c.op, c.mark), (Op::Remove, Some(Mark::Remove)));
    assert_eq!(c.before, text("nginx.service"));

    let mut a = b.clone();
    a.rollback.mode = RollbackMode::Manual;
    let c = only(&b, &a);
    assert_eq!((c.op, c.mark), (Op::Change, Some(Mark::Lower)));
    assert_eq!(c.before, Some(Value::Word("auto")));
    assert_eq!(c.after, Some(Value::Word("manual")));

    let mut a = b.clone();
    a.ai.endpoint = Some("https://ai.example/v1".into());
    let c = only(&b, &a);
    assert_eq!((c.op, c.mark), (Op::Add, Some(Mark::Destination)));

    // Plain: the language, and strengthening rules.
    let mut a = b.clone();
    a.ai.language = "ja".into();
    assert_eq!(only(&b, &a).mark, None);
    let mut a = b.clone();
    a.approval.second_signer = SecondSigner::Other;
    assert_eq!(only(&b, &a).mark, None);
    assert_eq!(only(&a, &b).mark, Some(Mark::Lower));
}

/// One change of one key, from the defaults: (key, change, expected mark).
type Case = (&'static str, fn(&mut Config), Option<Mark>);

#[test]
fn the_rule_of_each_key() {
    use Mark::{Destination as D, Lower as L, Narrow as N, Widen as W};
    let cases: &[Case] = &[
        (
            "approval.mode",
            |c| c.approval.mode = Mode::AutoKev,
            Some(L),
        ),
        (
            "approval.signers",
            |c| c.approval.signers = "/etc/pezate/other.d/".into(),
            Some(L),
        ),
        (
            "approval.second_signer",
            |c| c.approval.second_signer = SecondSigner::Other,
            None,
        ),
        (
            "allow.packages",
            |c| c.allow.packages = s(&["nginx"]),
            Some(W),
        ),
        (
            "allow.packages_all_security",
            |c| c.allow.packages_all_security = true,
            Some(W),
        ),
        (
            "allow.file_paths",
            |c| c.allow.file_paths = s(&["/srv/www"]),
            Some(W),
        ),
        (
            "allow.sshd_options",
            |c| c.allow.sshd_options = s(&["PermitRootLogin"]),
            Some(W),
        ),
        (
            "allow.sysctl_keys",
            |c| c.allow.sysctl_keys = s(&["kernel.kptr_restrict"]),
            Some(W),
        ),
        (
            "allow.modules_block",
            |c| c.allow.modules_block = s(&["usb-storage"]),
            Some(W),
        ),
        ("level_b.enabled", |c| c.level_b.enabled = false, Some(N)),
        (
            "level_b.sources",
            |c| c.level_b.sources = "/etc/pezate/other/".into(),
            Some(W),
        ),
        (
            "snapshot.backend",
            |c| c.snapshot.backend = SnapshotBackend::None,
            Some(L),
        ),
        (
            "snapshot.config",
            |c| c.snapshot.config = "home".into(),
            Some(L),
        ),
        (
            "snapshot.retain_days",
            |c| c.snapshot.retain_days = 1,
            Some(L),
        ),
        (
            "snapshot.retain_days",
            |c| c.snapshot.retain_days = 30,
            None,
        ),
        (
            "healthcheck.second_check_after",
            |c| c.healthcheck.second_check_after = 30,
            Some(L),
        ),
        (
            "healthcheck.second_check_after",
            |c| c.healthcheck.second_check_after = 600,
            None,
        ),
        ("healthcheck.settle", |c| c.healthcheck.settle = 0, Some(L)),
        ("healthcheck.settle", |c| c.healthcheck.settle = 120, None),
        (
            "healthcheck.ignore_ports",
            |c| c.healthcheck.ignore_ports = vec![8080],
            Some(L),
        ),
        (
            "healthcheck.ignore_units",
            |c| c.healthcheck.ignore_units = s(&["a.service"]),
            Some(L),
        ),
        (
            "ai.provider",
            |c| c.ai.provider = Some(AiProvider::OpenAi),
            Some(D),
        ),
        ("ai.model", |c| c.ai.model = "m2".into(), Some(D)),
        (
            "ai.auditor_model",
            |c| c.ai.auditor_model = "m3".into(),
            Some(D),
        ),
        (
            "ai.ca_file",
            |c| c.ai.ca_file = Some("/etc/pezate/ca.pem".into()),
            Some(D),
        ),
        ("ai.timeout_sec", |c| c.ai.timeout_sec = 5, Some(D)),
        ("ai.retries", |c| c.ai.retries = 9, Some(D)),
        (
            "ai.language_name",
            |c| c.ai.language_name = Some("Thai".into()),
            None,
        ),
        (
            "scan.paths",
            |c| c.scan.paths.push("/opt/*/bin".into()),
            Some(W),
        ),
        (
            "scan.paths",
            |c| c.scan.paths.retain(|p| p != "/opt"),
            Some(L),
        ),
        (
            "notify.email",
            |c| c.notify.email = "ops@example.org".into(),
            Some(D),
        ),
        ("notify.journal", |c| c.notify.journal = false, Some(L)),
        ("notify.spool", |c| c.notify.spool = false, Some(L)),
        ("notify.webhook", |c| c.notify.webhook = true, Some(D)),
        (
            "notify.webhook_url_file",
            |c| c.notify.webhook_url_file = "/etc/pezate/u".into(),
            Some(D),
        ),
        (
            "notify.webhook_key_file",
            |c| c.notify.webhook_key_file = "/etc/pezate/k".into(),
            Some(D),
        ),
        (
            "notify.allowed_hosts",
            |c| c.notify.allowed_hosts = vec![webhook::Host::parse("hooks.example.org").unwrap()],
            Some(D),
        ),
        (
            "notify.allow_private",
            |c| c.notify.allow_private = true,
            Some(D),
        ),
        ("notify.timeout_sec", |c| c.notify.timeout_sec = 60, Some(W)),
        ("notify.timeout_sec", |c| c.notify.timeout_sec = 1, Some(L)),
        ("notify.retries", |c| c.notify.retries = 5, Some(W)),
        (
            "notify.max_per_hour",
            |c| c.notify.max_per_hour = 1,
            Some(L),
        ),
        (
            "notify.format",
            |c| c.notify.format = NotifyFormat::Slack,
            Some(D),
        ),
        (
            "notify.include",
            |c| c.notify.include = vec![NotifyInclude::Cves],
            Some(W),
        ),
        (
            "repositories.official",
            |c| c.repositories.official = Some(Vec::new()),
            Some(L),
        ),
        (
            "repositories.custom_packages",
            |c| c.repositories.custom_packages = CustomPackages::Refuse,
            None,
        ),
        (
            "host.protection_level",
            |c| c.host.protection_level = Declaration::Declared(ProtectionLevel::Pl3),
            None,
        ),
        (
            "host.protection_level",
            |c| c.host.protection_level = Declaration::Declared(ProtectionLevel::Pl1),
            Some(L),
        ),
    ];
    let b = defaults();
    for (key, change, mark) in cases {
        let mut a = b.clone();
        change(&mut a);
        let c = only(&b, &a);
        assert_eq!((c.key, c.mark), (*key, *mark), "{c:?}");
    }
}

#[test]
fn the_reverse_rules() {
    let b = defaults();
    let mut a = b.clone();
    a.allow.packages_all_security = true;
    assert_eq!(only(&a, &b).mark, Some(Mark::Narrow));
    a = b.clone();
    a.level_b.enabled = false;
    assert_eq!(only(&a, &b).mark, Some(Mark::Widen));
    a = b.clone();
    a.snapshot.backend = SnapshotBackend::None;
    assert_eq!(only(&a, &b).mark, None);
    a = b.clone();
    a.rollback.mode = RollbackMode::Manual;
    assert_eq!(only(&a, &b).mark, None);
    a = b.clone();
    a.repositories.custom_packages = CustomPackages::Refuse;
    assert_eq!(only(&a, &b).mark, Some(Mark::Lower));
    a = b.clone();
    a.notify.webhook = true;
    assert_eq!(only(&a, &b).mark, Some(Mark::Lower));
    a = b.clone();
    a.notify.allow_private = true;
    assert_eq!(only(&a, &b).mark, None);
    a = b.clone();
    a.approval.mode = Mode::AutoLowRisk;
    assert_eq!(only(&a, &b).mark, None);
    a = b.clone();
    a.healthcheck.ignore_units = s(&["a.service"]);
    assert_eq!(only(&a, &b).mark, Some(Mark::Remove));
    a = b.clone();
    a.ai.language_name = Some("Thai".into());
    let c = only(&a, &b);
    assert_eq!((c.op, c.mark), (Op::Remove, Some(Mark::Remove)));
    a = b.clone();
    a.ai.endpoint = Some("https://ai.example/v1".into());
    let c = only(&a, &b);
    assert_eq!((c.op, c.mark), (Op::Remove, Some(Mark::Destination)));
}

#[test]
fn health_check_profiles_and_their_network() {
    let b = defaults();
    let mut a = b.clone();
    a.healthcheck.profiles = vec![HealthcheckProfile {
        name: "web".into(),
        net: true,
    }];
    let c = d(&b, &a).changes;
    let got: Vec<_> = c.iter().map(|c| (c.key, c.op, c.mark)).collect();
    assert_eq!(
        got,
        [
            ("healthcheck.profiles", Op::Add, Some(Mark::Widen)),
            ("healthcheck.net_profiles", Op::Add, Some(Mark::Widen)),
        ]
    );
    // Only the network is taken away: Lower, not Remove.
    let mut no_net = a.clone();
    no_net.healthcheck.profiles[0].net = false;
    let c = only(&a, &no_net);
    assert_eq!(
        (c.key, c.op, c.mark),
        ("healthcheck.net_profiles", Op::Remove, Some(Mark::Lower))
    );
    // The whole profile is taken away: Lower too (table A).
    let c = only(&no_net, &b);
    assert_eq!(
        (c.key, c.op, c.mark),
        ("healthcheck.profiles", Op::Remove, Some(Mark::Lower))
    );
}

#[test]
fn official_repositories() {
    let b = defaults();
    let mut listed = b.clone();
    listed.repositories.official = Some(s(&["deb.debian.org_debian_dists_bookworm"]));
    let got: Vec<_> = d(&b, &listed)
        .changes
        .into_iter()
        .map(|c| (c.op, c.before, c.after, c.mark))
        .collect();
    assert_eq!(
        got,
        [
            (
                Op::Change,
                Some(Value::Word(OS_SOURCES)),
                Some(Value::Word(LISTED)),
                Some(Mark::Lower)
            ),
            (
                Op::Add,
                None,
                text("deb.debian.org_debian_dists_bookworm"),
                Some(Mark::Lower)
            ),
        ]
    );
    let back: Vec<_> = d(&listed, &b)
        .changes
        .into_iter()
        .map(|c| (c.op, c.mark))
        .collect();
    assert_eq!(
        back,
        [
            (Op::Change, Some(Mark::Lower)),
            (Op::Remove, Some(Mark::Remove))
        ]
    );
    let mut more = listed.clone();
    more.repositories
        .official
        .as_mut()
        .unwrap()
        .push("esm.ubuntu.com_apps_ubuntu_dists_jammy-apps-security".into());
    let c = only(&listed, &more);
    assert_eq!((c.op, c.mark), (Op::Add, Some(Mark::Lower)));
}

#[test]
fn protection_level() {
    let lv = |l| Declaration::Declared(l);
    let mut b = defaults();
    let mut a = defaults();
    // Undeclared is treated as Protect-2: declaring PL2 lowers nothing.
    a.host.protection_level = lv(ProtectionLevel::Pl2);
    let c = only(&b, &a);
    assert_eq!((c.op, c.mark), (Op::Add, None));
    assert_eq!(c.after, Some(Value::Word("PL2")));
    a.host.protection_level = lv(ProtectionLevel::Pl0);
    assert_eq!(only(&b, &a).mark, Some(Mark::Lower));
    // Taking a declared level out is at least Remove.
    b.host.protection_level = lv(ProtectionLevel::Pl1);
    a.host.protection_level = Declaration::NotDeclared;
    let c = only(&b, &a);
    assert_eq!((c.op, c.mark), (Op::Remove, Some(Mark::Remove)));
    a.host.protection_level = Declaration::Invalid;
    let c = only(&b, &a);
    assert_eq!(c.after, Some(Value::Word("invalid")));
    assert_eq!(c.mark, None);
    b.host.protection_level = lv(ProtectionLevel::Pl3);
    assert_eq!(only(&b, &a).mark, Some(Mark::Lower));
}

#[test]
fn all_security_carries_its_fixed_note() {
    let b = defaults();
    let mut a = b.clone();
    a.allow.packages_all_security = true;
    let r = d(&b, &a);
    assert_eq!(r.changes[0].note(), Some(NOTE_ALL_SECURITY));
    let t = r.to_text();
    assert!(t.contains(&format!("\n    {NOTE_ALL_SECURITY}\n")), "{t}");
    let j: serde_json::Value = serde_json::from_str(&r.to_json()).unwrap();
    assert_eq!(j["changes"][0]["note"], NOTE_ALL_SECURITY);
    assert_eq!(d(&a, &b).changes[0].note(), None);
}

#[test]
fn every_key_is_compared_and_in_order() {
    // Change every key at once.
    let b = defaults();
    let mut a = b.clone();
    a.approval.mode = Mode::AutoKev;
    a.approval.signers = "/x/".into();
    a.approval.second_signer = SecondSigner::Other;
    a.allow.packages = s(&["p"]);
    a.allow.packages_all_security = true;
    a.allow.units = s(&["u.service"]);
    a.allow.file_paths = s(&["/srv"]);
    a.allow.sshd_options = s(&["o"]);
    a.allow.sysctl_keys = s(&["k"]);
    a.allow.modules_block = s(&["m"]);
    a.level_b.enabled = !b.level_b.enabled;
    a.level_b.sources = "/y/".into();
    a.snapshot.backend = SnapshotBackend::None;
    a.snapshot.config = "c".into();
    a.snapshot.retain_days = 2;
    a.rollback.mode = RollbackMode::Manual;
    a.healthcheck.second_check_after = 31;
    a.healthcheck.profiles = vec![HealthcheckProfile {
        name: "w".into(),
        net: true,
    }];
    a.healthcheck.settle = 1;
    a.healthcheck.ignore_ports = vec![1];
    a.healthcheck.ignore_units = s(&["i.service"]);
    a.ai.provider = Some(AiProvider::Local);
    a.ai.endpoint = Some("https://e".into());
    a.ai.model = "m".into();
    a.ai.auditor_model = "am".into();
    a.ai.ca_file = Some("/ca".into());
    a.ai.timeout_sec = 3;
    a.ai.retries = 1;
    a.ai.language = "other".into();
    a.ai.language_name = Some("n".into());
    a.scan.paths = s(&["/q"]);
    a.notify.email = "e@example.org".into();
    a.notify.journal = false;
    a.notify.spool = false;
    a.notify.webhook = true;
    a.notify.webhook_url_file = "/u".into();
    a.notify.webhook_key_file = "/k".into();
    a.notify.allowed_hosts = vec![webhook::Host::parse("h.example").unwrap()];
    a.notify.allow_private = true;
    a.notify.timeout_sec = 59;
    a.notify.retries = 4;
    a.notify.max_per_hour = 7;
    a.notify.format = NotifyFormat::Slack;
    a.notify.include = vec![NotifyInclude::Packages];
    a.repositories.official = Some(s(&["r"]));
    a.repositories.custom_packages = CustomPackages::Refuse;
    a.host.protection_level = Declaration::Declared(ProtectionLevel::Pl0);

    let r = d(&b, &a);
    let mut seen: Vec<&str> = r.changes.iter().map(|c| c.key).collect();
    // Output follows KEYS.
    let pos = |k: &str| KEYS.iter().position(|x| *x == k).unwrap();
    assert!(seen.windows(2).all(|w| pos(w[0]) <= pos(w[1])), "{seen:?}");
    seen.dedup();
    assert_eq!(seen, KEYS);
    for k in KEYS {
        assert!(rule(k).is_some(), "{k}");
    }
    assert_eq!(rule("allow.nothing"), None);
    let unique: BTreeSet<_> = KEYS.iter().collect();
    assert_eq!(unique.len(), KEYS.len());
}

#[test]
fn list_order_and_repeats_do_not_matter_and_output_is_sorted() {
    let mut b = defaults();
    b.allow.packages = s(&["c", "a", "b"]);
    let mut a = b.clone();
    a.allow.packages = s(&["b", "a", "c", "a"]);
    assert!(d(&b, &a).is_empty());

    a.allow.packages = s(&["z", "b", "y"]);
    let got: Vec<_> = d(&b, &a)
        .changes
        .into_iter()
        .map(|c| (c.op, c.before.or(c.after)))
        .collect();
    assert_eq!(
        got,
        [
            (Op::Remove, text("a")),
            (Op::Remove, text("c")),
            (Op::Add, text("y")),
            (Op::Add, text("z")),
        ]
    );
    // The same inputs in another order give the same bytes.
    let mut a2 = a.clone();
    a2.allow.packages.reverse();
    let mut b2 = b.clone();
    b2.allow.packages.reverse();
    assert_eq!(d(&b, &a).to_text(), d(&b2, &a2).to_text());
    assert_eq!(d(&b, &a).to_json(), d(&b2, &a2).to_json());
}

#[test]
fn text_form() {
    let b = defaults();
    let mut a = b.clone();
    a.allow.packages = s(&["nginx"]);
    a.rollback.mode = RollbackMode::Manual;
    a.ai.endpoint = Some("https://ai.example/v1".into());
    a.ai.language = "ja".into();
    let t = d(&b, &a).to_text();
    assert_eq!(
        t,
        "+ allow.packages \"nginx\" [WIDEN]\n\
         ~ rollback.mode auto -> manual [LOWER]\n\
         + ai.endpoint \"https://ai.example/v1\" [DESTINATION]\n\
         ~ ai.language \"en\" -> \"ja\"\n\
         4 changes, 3 marked.\n"
    );
    let r = d(&a, &b);
    assert!(r
        .to_text()
        .starts_with("- allow.packages \"nginx\" [REMOVE]\n"));
    assert!(r
        .to_text()
        .contains("- ai.endpoint \"https://ai.example/v1\" [DESTINATION]\n"));
}

#[test]
fn json_form_has_stable_keys() {
    let b = defaults();
    let mut a = b.clone();
    a.allow.packages = s(&["nginx"]);
    a.snapshot.retain_days = 3;
    let j = d(&b, &a).to_json();
    assert_eq!(
        j,
        concat!(
            r#"{"changes":["#,
            r#"{"after":{"type":"text","value":"nginx"},"before":null,"key":"allow.packages","mark":"WIDEN","note":null,"op":"add"},"#,
            r#"{"after":{"type":"number","value":3},"before":{"type":"number","value":7},"key":"snapshot.retain_days","mark":"LOWER","note":null,"op":"change"}"#,
            r#"],"current":"present","marked":2,"schema":"pezate-config-diff/1"}"#
        )
    );
}

/// No byte that could drive a terminal, and nothing outside printable
/// ASCII but the line breaks of the text form.
fn assert_safe(out: &str) {
    assert!(
        out.bytes().all(|b| b == b'\n' || (0x20..0x7f).contains(&b)),
        "{out:?}"
    );
}

#[test]
fn hostile_values_are_escaped_and_never_cut() {
    let hostile = [
        "\u{1b}[2J\u{1b}]0;title\u{7}",
        "safe\u{202E}gnp.exe",
        "a\u{2066}b\u{2069}c\u{200B}d\u{FEFF}",
        "line\nbreak\rreturn\ttab",
        "\u{85}\u{9b}31m",
        "quote\" -> \"fake\" [WIDEN]",
        "back\\slash\\u{202E}",
        "e\u{301}\u{301}\u{301}\u{301}\u{301}\u{301}",
    ];
    let b = defaults();
    for h in hostile {
        let mut a = b.clone();
        a.ai.model = h.into();
        a.allow.packages = vec![h.to_owned()];
        let r = d(&b, &a);
        let t = r.to_text();
        let j = r.to_json();
        assert_safe(&t);
        assert_safe(&j);
        // One line per change, and the count line: no injected line break.
        assert_eq!(t.lines().count(), 3, "{t}");
        // A forged mark inside a quoted value stays inside the quotes.
        for line in t.lines().take(2) {
            let label_at = line.rfind(" [").unwrap();
            assert!(line[..label_at].ends_with('"'), "{line}");
        }
        // The JSON value is the escaped text.
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(
            v["changes"][0]["after"]["value"],
            pezate_render::ident(h).as_str()
        );
    }

    let long = "x".repeat(100_000) + "\u{202E}end";
    let mut a = b.clone();
    a.allow.units = vec![long.clone()];
    let t = d(&b, &a).to_text();
    assert_safe(&t);
    assert!(t.contains(&pezate_render::ident(&long)));
    assert!(t.contains("\\u{202E}end\" [WIDEN]"));
}

#[test]
fn marked_count_and_limit() {
    let b = defaults();
    let mut a = b.clone();
    a.allow.packages = (0..25).map(|i| format!("p{i:02}")).collect();
    a.ai.language = "ja".into();
    let r = d(&b, &a);
    assert_eq!(r.changes.len(), 26);
    assert_eq!(r.marked_count(), 25);
    assert!(r.marked_count() > MAX_MARKED_LINES);
}

#[test]
fn fixed_words_are_ascii_and_distinct() {
    let codes: BTreeSet<_> = Mark::ALL.iter().map(|m| m.code()).collect();
    assert_eq!(codes.len(), Mark::ALL.len());
    for m in Mark::ALL {
        assert_eq!(m.label(), format!("[{}]", m.code()));
    }
    for w in [
        render::MISSING,
        render::NO_CHANGES,
        render::NOT_SET,
        NOTE_ALL_SECURITY,
        SCHEMA,
        OS_SOURCES,
        LISTED,
    ] {
        assert_safe(w);
        assert!(!w.contains('\n'));
    }
}

#[test]
fn sources_are_ascii_only() {
    for (name, src) in [
        ("lib.rs", include_str!("lib.rs")),
        ("render.rs", include_str!("render.rs")),
        ("tests.rs", include_str!("tests.rs")),
        ("Cargo.toml", include_str!("../Cargo.toml")),
    ] {
        assert!(src.is_ascii(), "{name}");
    }
}

#[test]
fn turning_a_protecting_capability_off_is_narrow() {
    let b = defaults();
    let mut on = b.clone();
    on.allow.packages_all_security = true;
    let mut off = b.clone();
    off.level_b.enabled = false;
    assert_eq!(
        d(&on, &b).to_text(),
        "~ allow.packages_all_security true -> false [NARROW]\n1 changes, 1 marked.\n"
    );
    assert_eq!(
        d(&b, &off).to_text(),
        "~ level_b.enabled true -> false [NARROW]\n1 changes, 1 marked.\n"
    );
    let j: serde_json::Value = serde_json::from_str(&d(&b, &off).to_json()).unwrap();
    assert_eq!(j["changes"][0]["mark"], "NARROW");
    assert_eq!(
        rule("level_b.enabled"),
        Some("to true: WIDEN; to false: NARROW")
    );
}

#[test]
fn every_field_of_the_configuration_gives_a_line() {
    // Names every field with no `..`, as `compare` does: a field added to
    // the configuration fails to build here until a case is added below.
    use pezate_config::{
        Ai, Allow, Approval, Healthcheck, Host, LevelB, Notify, Repositories, Rollback, Scan,
        Snapshot,
    };
    let Config {
        approval:
            Approval {
                mode: _,
                signers: _,
                second_signer: _,
            },
        allow:
            Allow {
                packages: _,
                packages_all_security: _,
                units: _,
                file_paths: _,
                sshd_options: _,
                sysctl_keys: _,
                modules_block: _,
            },
        level_b: LevelB {
            enabled: _,
            sources: _,
        },
        snapshot:
            Snapshot {
                backend: _,
                config: _,
                retain_days: _,
            },
        rollback: Rollback { mode: _ },
        healthcheck:
            Healthcheck {
                second_check_after: _,
                profiles: _,
                settle: _,
                ignore_ports: _,
                ignore_units: _,
            },
        ai:
            Ai {
                provider: _,
                endpoint: _,
                model: _,
                auditor_model: _,
                ca_file: _,
                timeout_sec: _,
                retries: _,
                language: _,
                language_name: _,
            },
        scan: Scan { paths: _ },
        notify:
            Notify {
                email: _,
                journal: _,
                spool: _,
                webhook: _,
                webhook_url_file: _,
                webhook_key_file: _,
                allowed_hosts: _,
                allow_private: _,
                timeout_sec: _,
                retries: _,
                max_per_hour: _,
                format: _,
                include: _,
            },
        repositories:
            Repositories {
                official: _,
                custom_packages: _,
            },
        host: Host {
            protection_level: _,
        },
    } = defaults();

    // One field changed at a time: each gives at least one line.
    type Edit = fn(&mut Config);
    let edits: &[Edit] = &[
        |c| c.approval.mode = Mode::AutoKev,
        |c| c.approval.signers = "/x/".into(),
        |c| c.approval.second_signer = SecondSigner::Other,
        |c| c.allow.packages = s(&["p"]),
        |c| c.allow.packages_all_security = !c.allow.packages_all_security,
        |c| c.allow.units = s(&["u.service"]),
        |c| c.allow.file_paths = s(&["/srv"]),
        |c| c.allow.sshd_options = s(&["o"]),
        |c| c.allow.sysctl_keys = s(&["k"]),
        |c| c.allow.modules_block = s(&["m"]),
        |c| c.level_b.enabled = !c.level_b.enabled,
        |c| c.level_b.sources = "/y/".into(),
        |c| c.snapshot.backend = SnapshotBackend::None,
        |c| c.snapshot.config = "c".into(),
        |c| c.snapshot.retain_days += 1,
        |c| c.rollback.mode = RollbackMode::Manual,
        |c| c.healthcheck.second_check_after += 1,
        |c| {
            c.healthcheck.profiles = vec![HealthcheckProfile {
                name: "w".into(),
                net: false,
            }]
        },
        |c| c.healthcheck.settle += 1,
        |c| c.healthcheck.ignore_ports = vec![1],
        |c| c.healthcheck.ignore_units = s(&["i.service"]),
        |c| c.ai.provider = Some(AiProvider::Local),
        |c| c.ai.endpoint = Some("https://e".into()),
        |c| c.ai.model = "m".into(),
        |c| c.ai.auditor_model = "am".into(),
        |c| c.ai.ca_file = Some("/ca".into()),
        |c| c.ai.timeout_sec += 1,
        |c| c.ai.retries += 1,
        |c| c.ai.language = "other".into(),
        |c| c.ai.language_name = Some("n".into()),
        |c| c.scan.paths = s(&["/q"]),
        |c| c.notify.email = "e@example.org".into(),
        |c| c.notify.journal = !c.notify.journal,
        |c| c.notify.spool = !c.notify.spool,
        |c| c.notify.webhook = !c.notify.webhook,
        |c| c.notify.webhook_url_file = "/u".into(),
        |c| c.notify.webhook_key_file = "/k".into(),
        |c| c.notify.allowed_hosts = vec![webhook::Host::parse("h.example").unwrap()],
        |c| c.notify.allow_private = !c.notify.allow_private,
        |c| c.notify.timeout_sec += 1,
        |c| c.notify.retries += 1,
        |c| c.notify.max_per_hour += 1,
        |c| c.notify.format = NotifyFormat::Slack,
        |c| c.notify.include = vec![NotifyInclude::Packages],
        |c| c.repositories.official = Some(s(&["r"])),
        |c| c.repositories.custom_packages = CustomPackages::Refuse,
        |c| c.host.protection_level = Declaration::Declared(ProtectionLevel::Pl0),
    ];
    // One edit per field named above (the net flag of a profile is
    // covered by health_check_profiles_and_their_network).
    assert_eq!(edits.len(), 47);
    let b = defaults();
    for (i, edit) in edits.iter().enumerate() {
        let mut a = b.clone();
        edit(&mut a);
        assert_ne!(a, b, "edit {i} changed nothing");
        assert!(!d(&b, &a).is_empty(), "edit {i} gave no line");
    }
}

/// Any change to a method that does not restore everything is Lower;
/// back to the snapshot is not.
#[test]
fn a_change_to_a_partial_restore_method_is_lower() {
    use SnapshotBackend::{DiffBackup, None as NoBackend, Snapper};
    for (from, to, lower) in [
        (Snapper, DiffBackup, true),
        (Snapper, NoBackend, true),
        (DiffBackup, NoBackend, true),
        (NoBackend, DiffBackup, true),
        (DiffBackup, Snapper, false),
        (NoBackend, Snapper, false),
    ] {
        let mut b = defaults();
        b.snapshot.backend = from;
        let mut a = b.clone();
        a.snapshot.backend = to;
        let c = only(&b, &a);
        assert_eq!(c.mark == Some(Mark::Lower), lower, "{from:?} to {to:?}");
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

/// The documented example configuration.
const EXAMPLE: &str = r#"[approval]
mode = "manual"            # manual / auto-low-risk; auto-kev is refused
signers = "/etc/pezate/signers.d/"
second_signer = "same"     # same / other

[allow]
packages = ["openssl", "openssh-server", "nginx", "libc6"]
packages_all_security = false
units = ["nginx.service", "ssh.service"]
file_paths = []            # where L2 file steps may write; empty by default

[level_b]
enabled = true
sources = "/etc/pezate/sources.d/"

[snapshot]
backend = "snapper"
config = "root"
retain_days = 7

[rollback]
mode = "auto"              # auto / manual

[healthcheck]
second_check_after = "5m"  # seconds, or "90s" / "5m" / "1h"; 30 s at least

[ai]
provider = "internal"      # internal / local / anthropic / openai
endpoint = "https://ai.internal.example:8443/v1"
model = "qwen3-32b"
auditor_model = ""
ca_file = "/etc/pezate/ai-ca.pem"
timeout_sec = 30
retries = 2

[scan]
paths = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/home/*/bin", "/opt"]

[notify]
slack_webhook = ""
email = ""

[repositories]
official = ["deb.debian.org_debian_dists_bookworm", "security.debian.org_debian-security_dists_bookworm-security_"]

[host]
protection_level = "PL1"   # PL0 .. PL3; treated as Protect-2 when left out
"#;

const TABLES: &[&str] = &[
    "approval",
    "allow",
    "level_b",
    "snapshot",
    "rollback",
    "healthcheck",
    "ai",
    "scan",
    "notify",
    "repositories",
    "host",
];

fn ok(s: &str) -> Config {
    match parse(s.as_bytes()) {
        Ok(c) => c,
        Err(e) => panic!("refused: {e}\n{s}"),
    }
}

fn err(s: &str) -> Error {
    match parse(s.as_bytes()) {
        Ok(_) => panic!("accepted:\n{s}"),
        Err(e) => e,
    }
}

fn code(s: &str) -> &'static str {
    err(s).code
}

/// A one-table document with one key.
fn one(table: &str, kv: &str) -> String {
    format!("[{table}]\n{kv}\n")
}

#[test]
fn example_parses_to_expected_values() {
    let c = ok(EXAMPLE);
    assert_eq!(c.approval.mode, Mode::Manual);
    assert_eq!(c.approval.signers, "/etc/pezate/signers.d/");
    assert_eq!(c.approval.second_signer, SecondSigner::Same);
    assert_eq!(
        c.allow.packages,
        ["openssl", "openssh-server", "nginx", "libc6"]
    );
    assert!(!c.allow.packages_all_security);
    assert_eq!(c.allow.units, ["nginx.service", "ssh.service"]);
    assert!(c.allow.file_paths.is_empty());
    assert!(c.level_b.enabled);
    assert_eq!(c.level_b.sources, "/etc/pezate/sources.d/");
    assert_eq!(c.snapshot.backend, SnapshotBackend::Snapper);
    assert_eq!(c.snapshot.config, "root");
    assert_eq!(c.snapshot.retain_days, 7);
    assert_eq!(c.rollback.mode, RollbackMode::Auto);
    assert_eq!(c.healthcheck.second_check_after, 300);
    assert_eq!(c.ai.provider, Some(AiProvider::Internal));
    assert_eq!(
        c.ai.endpoint.as_deref(),
        Some("https://ai.internal.example:8443/v1")
    );
    assert_eq!(c.ai.model, "qwen3-32b");
    assert_eq!(c.ai.auditor_model, "");
    assert_eq!(c.ai.ca_file.as_deref(), Some("/etc/pezate/ai-ca.pem"));
    assert_eq!(c.ai.timeout_sec, 30);
    assert_eq!(c.ai.retries, 2);
    assert_eq!(c.scan.paths.len(), 8);
    assert_eq!(c.scan.paths[6], "/home/*/bin");
    assert_eq!(c.repositories.official.as_ref().map(Vec::len), Some(2));
    assert_eq!(c.notify.email, "");
    assert_eq!(
        c.host.protection_level,
        Declaration::Declared(ProtectionLevel::Pl1)
    );
}

fn assert_safe_defaults(c: &Config) {
    assert_eq!(c.approval.mode, Mode::Manual);
    assert_eq!(c.approval.signers, "/etc/pezate/signers.d/");
    assert_eq!(c.approval.second_signer, SecondSigner::Same);
    assert!(c.allow.packages.is_empty());
    assert!(!c.allow.packages_all_security);
    assert!(c.allow.units.is_empty());
    assert!(c.allow.file_paths.is_empty());
    assert!(c.level_b.enabled, "owner's decision: LevelB on by default");
    assert_eq!(c.level_b.sources, "/etc/pezate/sources.d/");
    assert_eq!(c.snapshot.backend, SnapshotBackend::Snapper);
    assert_eq!(c.snapshot.config, "root");
    assert_eq!(c.snapshot.retain_days, 7);
    assert_eq!(c.rollback.mode, RollbackMode::Auto);
    assert_eq!(c.healthcheck.second_check_after, 300);
    assert!(c.healthcheck.profiles.is_empty());
    assert_eq!(c.ai.provider, None);
    assert_eq!(c.ai.endpoint, None);
    assert_eq!(c.ai.ca_file, None);
    assert_eq!(c.ai.timeout_sec, crate::AI_TIMEOUT_DEFAULT_SECS);
    assert_eq!(crate::AI_TIMEOUT_DEFAULT_SECS, 180);
    assert!((ai::TIMEOUT_MIN_SECS..=ai::TIMEOUT_MAX_SECS).contains(&crate::AI_TIMEOUT_DEFAULT_SECS));
    assert_eq!(c.ai.retries, 2);
    assert_eq!(c.scan.paths.len(), 8);
    assert!(c.notify.journal && c.notify.spool);
    assert!(!c.notify.webhook, "the webhook is off by default");
    assert_eq!(
        c.notify.webhook_url_file,
        "/etc/pezate/notify.d/webhook.url"
    );
    assert_eq!(
        c.notify.webhook_key_file,
        "/etc/pezate/notify.d/webhook.key"
    );
    assert!(c.notify.allowed_hosts.is_empty());
    assert!(!c.notify.allow_private);
    assert_eq!(c.notify.timeout_sec, 10);
    assert_eq!(c.notify.retries, 3);
    assert_eq!(c.notify.max_per_hour, 30);
    assert_eq!(c.notify.format, NotifyFormat::Pezate);
    assert!(c.notify.include.is_empty());
    assert_eq!(c.repositories.official, None);
    assert_eq!(c.repositories.custom_packages, CustomPackages::Mark);
    assert_eq!(c.host.protection_level, Declaration::NotDeclared);
}

#[test]
fn empty_file_gives_safe_defaults() {
    assert_safe_defaults(&ok(""));
    // Comments and whitespace only.
    assert_safe_defaults(&ok("# nothing\n\n   \n"));
}

#[test]
fn empty_tables_give_safe_defaults() {
    let all: String = TABLES.iter().fold(String::new(), |mut s, t| {
        use std::fmt::Write;
        let _ = writeln!(s, "[{t}]");
        s
    });
    assert_safe_defaults(&ok(&all));
}

#[test]
fn unknown_key_at_top_level() {
    assert_eq!(code("mode = \"manual\"\n"), "bad_toml");
    assert_eq!(code(&format!("extra = 1\n{EXAMPLE}")), "bad_toml");
}

#[test]
fn unknown_key_in_each_table() {
    for t in TABLES {
        let s = one(t, "no_such_key = 1");
        assert_eq!(code(&s), "bad_toml", "{t}");
        // Also inside the full example.
        let s = EXAMPLE.replace(&format!("[{t}]\n"), &format!("[{t}]\nno_such_key = 1\n"));
        assert_eq!(code(&s), "bad_toml", "{t}");
    }
}

#[test]
fn unknown_table() {
    assert_eq!(code("[allowed]\npackages = []\n"), "bad_toml");
    assert_eq!(code("[allow.extra]\nx = 1\n"), "bad_toml");
    assert_eq!(code(&format!("{EXAMPLE}\n[extra]\n")), "bad_toml");
}

#[test]
fn duplicate_key_is_refused_by_toml() {
    // The same text without the duplicate is fine, so the refusal is due to
    // the duplicate itself.
    ok("[approval]\nmode = \"manual\"\n");
    assert_eq!(
        code("[approval]\nmode = \"manual\"\nmode = \"manual\"\n"),
        "bad_toml"
    );
    assert_eq!(
        code("[approval]\nmode = \"dry-run\"\nmode = \"manual\"\n"),
        "bad_toml"
    );
    assert_eq!(
        code("[allow]\nunits = []\nunits = [\"nginx.service\"]\n"),
        "bad_toml"
    );
    // Dotted keys colliding with a table key.
    assert_eq!(
        code("approval.mode = \"manual\"\n[approval]\nmode = \"manual\"\n"),
        "bad_toml"
    );
    // Quoted and bare spellings of the same key.
    assert_eq!(
        code("[approval]\nmode = \"manual\"\n\"mode\" = \"dry-run\"\n"),
        "bad_toml"
    );
}

#[test]
fn table_redefinition_is_refused_by_toml() {
    ok("[allow]\nunits = []\n[approval]\nmode = \"manual\"\n");
    assert_eq!(
        code("[allow]\nunits = []\n[approval]\nmode = \"manual\"\n[allow]\npackages = []\n"),
        "bad_toml"
    );
    // Empty redefinition.
    assert_eq!(code("[allow]\n[allow]\n"), "bad_toml");
    // Inline table then header.
    assert_eq!(
        code("allow = { units = [] }\n[allow]\npackages = []\n"),
        "bad_toml"
    );
    // The whole example twice.
    assert_eq!(code(&format!("{EXAMPLE}{EXAMPLE}")), "bad_toml");
}

#[test]
fn equivalent_spellings_are_accepted() {
    // Dotted keys and inline tables are plain TOML and mean the same.
    let c = ok("approval.second_signer = \"other\"\nallow = { units = [\"nginx.service\"] }\n");
    assert_eq!(c.approval.second_signer, SecondSigner::Other);
    assert_eq!(c.allow.units, ["nginx.service"]);
}

#[test]
fn wrong_types() {
    for (t, kv) in [
        ("approval", "mode = 1"),
        ("approval", "mode = \"Manual\""),
        ("approval", "mode = \"auto\""),
        ("approval", "second_signer = true"),
        ("approval", "second_signer = \"nobody\""),
        ("approval", "signers = [\"/etc/pezate/signers.d/\"]"),
        ("allow", "packages = \"openssl\""),
        ("allow", "packages = [1]"),
        ("allow", "packages_all_security = \"false\""),
        ("allow", "packages_all_security = 0"),
        ("allow", "units = { a = 1 }"),
        ("allow", "file_paths = [true]"),
        ("level_b", "enabled = \"yes\""),
        ("level_b", "enabled = 1"),
        ("snapshot", "backend = \"lvm\""),
        ("snapshot", "retain_days = \"7\""),
        ("snapshot", "retain_days = 7.0"),
        ("snapshot", "backend = \"None\""),
        ("snapshot", "backend = \"\""),
        ("ai", "provider = \"none\""),
        ("ai", "timeout_sec = 1.5"),
        ("ai", "retries = true"),
        ("ai", "endpoint = 1"),
        ("scan", "paths = \"/bin\""),
        ("notify", "email = []"),
        ("notify", "journal = \"true\""),
        ("notify", "spool = 1"),
        ("notify", "webhook = \"true\""),
        ("notify", "webhook = 1"),
        ("notify", "allow_private = \"no\""),
        ("notify", "allowed_hosts = \"hooks.example.org\""),
        ("notify", "allowed_hosts = [1]"),
        ("notify", "include = \"cves\""),
        ("notify", "timeout_sec = 1.5"),
        ("notify", "max_per_hour = \"30\""),
        ("notify", "format = \"json\""),
        ("notify", "format = \"Slack\""),
        ("notify", "format = 1"),
        ("notify", "webhook_url_file = 1"),
    ] {
        assert_eq!(code(&one(t, kv)), "bad_toml", "{t}: {kv}");
    }
    // A table given as a value.
    assert_eq!(code("approval = \"manual\"\n"), "bad_toml");
    assert_eq!(code("allow = []\n"), "bad_toml");
    // A struct written as an array, filled by position.
    assert_eq!(code("approval = [\"dry-run\"]\n"), "bad_toml");
    assert_eq!(
        code("snapshot = [\"snapper\", \"root\", 7, true]\n"),
        "bad_toml"
    );
    // An enum written as a table.
    assert_eq!(code("[approval]\nmode = { manual = {} }\n"), "bad_toml");
    assert_eq!(code("[approval]\nmode = { dry-run = 1 }\n"), "bad_toml");
    assert_eq!(code("[approval.mode]\nmanual = {}\n"), "bad_toml");
    assert_eq!(code("[ai]\nprovider = [{ local = {} }]\n"), "bad_toml");
}

#[test]
fn raw_bom() {
    let mut b = vec![0xef, 0xbb, 0xbf];
    b.extend_from_slice(EXAMPLE.as_bytes());
    assert_eq!(parse(&b).unwrap_err(), Error::new("bom"));
    assert_eq!(parse(&[0xef, 0xbb, 0xbf]).unwrap_err().code, "bom");
}

#[test]
fn raw_nul() {
    assert_eq!(parse(b"\0").unwrap_err().code, "nul");
    let s = EXAMPLE.replace("qwen3-32b", "qwen3\u{0}32b");
    assert_eq!(code(&s), "nul");
    let s = format!("{EXAMPLE}# trailing\0comment\n");
    assert_eq!(code(&s), "nul");
}

#[test]
fn raw_oversize() {
    let mut s = String::from(EXAMPLE);
    while s.len() <= MAX_BYTES {
        s.push_str("# padding padding padding padding padding padding padding\n");
    }
    assert_eq!(code(&s), "too_large");
    // Exactly at the limit is fine.
    let mut s = String::from(EXAMPLE);
    s.push_str(&"#".repeat(MAX_BYTES - s.len()));
    assert_eq!(s.len(), MAX_BYTES);
    ok(&s);
}

#[test]
fn raw_invalid_utf8() {
    assert_eq!(parse(&[0xff]).unwrap_err().code, "not_utf8");
    let mut b = EXAMPLE.as_bytes().to_vec();
    b.extend_from_slice(b"# \xc3\x28\n");
    assert_eq!(parse(&b).unwrap_err().code, "not_utf8");
    // Overlong encoding of '/'.
    assert_eq!(parse(b"# \xc0\xaf\n").unwrap_err().code, "not_utf8");
    // Truncated sequence at the end.
    assert_eq!(parse(b"# \xe2\x82").unwrap_err().code, "not_utf8");
}

#[test]
fn display_has_code_and_field_only() {
    let e = err(&one("approval", "signers = \"SECRET-LOOKING-TEXT\""));
    assert_eq!(e.code, "bad_dir_path");
    assert_eq!(e.field, Some("approval.signers"));
    let shown = e.to_string();
    assert_eq!(shown, "bad_dir_path (approval.signers)");
    assert!(!shown.contains("SECRET"));
    let e = err("[approval]\nSECRET-LOOKING-TEXT = 1\n");
    assert_eq!(e.to_string(), "bad_toml");
}

#[test]
fn auto_kev_is_refused_and_auto_low_risk_is_read() {
    let e = err(&one("approval", "mode = \"auto-kev\""));
    assert_eq!(e, Error::at("auto_approval_not_available", "approval.mode"));
    let s = EXAMPLE.replace("mode = \"manual\"", "mode = \"auto-kev\"");
    assert_eq!(code(&s), "auto_approval_not_available");
    assert_eq!(
        ok(&one("approval", "mode = \"auto-low-risk\""))
            .approval
            .mode,
        Mode::AutoLowRisk
    );
    assert_eq!(
        ok(&one("approval", "mode = \"manual\"")).approval.mode,
        Mode::Manual
    );
}

#[test]
fn second_signer_other() {
    let c = ok(&one("approval", "second_signer = \"other\""));
    assert_eq!(c.approval.second_signer, SecondSigner::Other);
}

/// A TOML basic string for `s` (escapes the characters the tests use).
fn toml_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn list(items: &[&str]) -> String {
    let inner: Vec<String> = items.iter().map(|s| toml_string(s)).collect();
    format!("[{}]", inner.join(", "))
}

#[test]
fn packages_rules() {
    let c = ok(&one(
        "allow",
        &format!(
            "packages = {}",
            list(&["openssl", "libc6", "g++", "libstdc++6", "python3.12"])
        ),
    ));
    assert_eq!(c.allow.packages.len(), 5);
    for bad in [
        "",
        "OpenSSL",
        "-x",
        "a",
        "open ssl",
        "nginx*",
        "\u{e9}t\u{e9}",
    ] {
        let e = err(&one("allow", &format!("packages = {}", list(&[bad]))));
        assert_eq!(
            e,
            Error::at("bad_package_name", "allow.packages"),
            "{bad:?}"
        );
    }
    let e = err(&one("allow", "packages = [\"nginx\", \"nginx\"]"));
    assert_eq!(e, Error::at("duplicate_entry", "allow.packages"));
}

#[test]
fn packages_follow_the_format() {
    // Upper case is valid for RPM but not for Debian.
    let s = one("allow", "packages = [\"NetworkManager\"]");
    assert_eq!(code(&s), "bad_package_name");
    let c = parse_for(s.as_bytes(), Format::Rpm).unwrap();
    assert_eq!(c.allow.packages, ["NetworkManager"]);
}

#[test]
fn units_rules() {
    let c = ok(&one(
        "allow",
        &format!(
            "units = {}",
            list(&[
                "nginx.service",
                "getty@tty1.service",
                "ssh.socket",
                "apt-daily.timer",
                "x.path",
                "y.path",
            ])
        ),
    ));
    assert_eq!(c.allow.units.len(), 6);
    for bad in [
        "",
        "nginx",
        ".service",
        "-x.service",
        ".x.service",
        "x.mount",
        "x y.service",
        "x/y.service",
        "x.service\n",
        "\u{e9}.service",
    ] {
        let e = err(&one("allow", &format!("units = {}", list(&[bad]))));
        assert_eq!(e, Error::at("bad_unit_name", "allow.units"), "{bad:?}");
    }
    let long = format!("{}.service", "a".repeat(247));
    assert_eq!(long.len(), 255);
    ok(&one("allow", &format!("units = {}", list(&[&long]))));
    let long = format!("{}.service", "a".repeat(248));
    assert_eq!(
        code(&one("allow", &format!("units = {}", list(&[&long])))),
        "bad_unit_name"
    );
    let e = err(&one(
        "allow",
        "units = [\"a.service\", \"b.service\", \"a.service\"]",
    ));
    assert_eq!(e, Error::at("duplicate_entry", "allow.units"));
}

#[test]
fn units_that_keep_logging_permissions_or_rollback_are_refused() {
    let refused = [
        // logging
        "systemd-journald.service",
        "systemd-journald.socket",
        "systemd-journald-dev-log.socket",
        "auditd.service",
        // permission checks
        "polkit.service",
        "dbus.service",
        "dbus.socket",
        "dbus-broker.service",
        "systemd-logind.service",
        // rollback
        "snapperd.service",
        // any systemd- unit
        "systemd-resolved.service",
        "systemd-tmpfiles-clean.timer",
        // pezate's own units
        "pezated-exec.service",
        "pezated-exec.socket",
        "pezated-plan.service",
        "pezate-rollback@.service",
        "pezate-rollback@x.service",
        "pezate-healthcheck@web.service",
        "pezated-collect.service",
        "pezated-audit.service",
    ];
    for u in refused {
        let e = err(&one("allow", &format!("units = {}", list(&[u]))));
        assert_eq!(e, Error::at("unit_refused", "allow.units"), "{u:?}");
    }
    // Listed after an allowed unit: still refused.
    let e = err(&one(
        "allow",
        "units = [\"nginx.service\", \"dbus.socket\"]",
    ));
    assert_eq!(e, Error::at("unit_refused", "allow.units"));
    // Ordinary units, including ones that only contain a refused name.
    for u in [
        "nginx.service",
        "ssh.service",
        "mydbus.service",
        "auditd-exporter.service",
        "app@systemd-x.service",
    ] {
        let c = ok(&one("allow", &format!("units = {}", list(&[u]))));
        assert_eq!(c.allow.units, vec![u.to_string()]);
    }
}

#[test]
fn units_that_must_never_start_are_refused() {
    // These entries become polkit rules: a typo must not let pezate start
    // a root shell, the emergency or rescue mode, or any target.
    for u in [
        "debug-shell.service",
        "emergency.service",
        "emergency.target",
        "rescue.service",
        "rescue.target",
        "multi-user.target",
        "graphical.target",
        "reboot.target",
        "poweroff.target",
        "app@x.target",
    ] {
        let e = err(&one("allow", &format!("units = {}", list(&[u]))));
        assert_eq!(e, Error::at("unit_refused", "allow.units"), "{u:?}");
    }
    let e = err(&one(
        "allow",
        "units = [\"nginx.service\", \"rescue.target\"]",
    ));
    assert_eq!(e, Error::at("unit_refused", "allow.units"));
    // Other types of the same names, and names that only contain them.
    for u in [
        "debug-shell.socket",
        "rescue-helper.service",
        "my-rescue.service",
        "emergency.timer",
        "target.service",
    ] {
        let c = ok(&one("allow", &format!("units = {}", list(&[u]))));
        assert_eq!(c.allow.units, vec![u.to_string()]);
    }
}

#[test]
fn list_size_limit() {
    let names = |n: usize| -> Vec<String> { (0..n).map(|i| format!("pkg{i}")).collect() };
    let at = names(MAX_ENTRIES);
    let refs: Vec<&str> = at.iter().map(String::as_str).collect();
    let c = ok(&one("allow", &format!("packages = {}", list(&refs))));
    assert_eq!(c.allow.packages.len(), MAX_ENTRIES);
    let over = names(MAX_ENTRIES + 1);
    let refs: Vec<&str> = over.iter().map(String::as_str).collect();
    for key in ["packages", "units", "file_paths"] {
        let e = err(&one("allow", &format!("{key} = {}", list(&refs))));
        assert_eq!(e.code, "too_many_entries", "{key}");
    }
    let e = err(&one("scan", &format!("paths = {}", list(&refs))));
    assert_eq!(e, Error::at("too_many_entries", "scan.paths"));
}

#[test]
fn file_paths_rules() {
    let good = [
        "/etc/nginx",
        "/srv/www",
        "/opt/app/conf",
        "/etc/hosts",
        "/var/www/html",
        "/etc/postgresql/16/main",
        "/a",
        "/etc/foo@bar:1,2+3",
    ];
    let c = ok(&one("allow", &format!("file_paths = {}", list(&good))));
    assert_eq!(c.allow.file_paths.len(), good.len());

    let e = err(&one("allow", "file_paths = [\"/\"]"));
    assert_eq!(e, Error::at("root_path", "allow.file_paths"));

    let long_ok = format!("/{}", "a".repeat(MAX_PATH - 1));
    ok(&one(
        "allow",
        &format!("file_paths = {}", list(&[&long_ok])),
    ));
    let long_bad = format!("/{}", "a".repeat(MAX_PATH));
    for bad in [
        "",
        "etc/nginx",
        "./etc",
        "/etc/nginx/",
        "/etc//nginx",
        "/etc/./nginx",
        "/etc/../etc/nginx",
        "/etc/nginx/.",
        "/etc/nginx/..",
        "//etc",
        "/etc/ngi nx",
        "/etc/ngi*nx",
        "/etc/*",
        "/etc/\u{e9}",
        "/etc/a\\b",
        "/etc/a\nb",
        "/etc/$HOME",
        "~/x",
        &long_bad,
    ] {
        let e = err(&one("allow", &format!("file_paths = {}", list(&[bad]))));
        assert_eq!(e, Error::at("bad_path", "allow.file_paths"), "{bad:?}");
    }

    for refused in [
        "/etc/ssh",
        "/etc/sudoers.d",
        "/etc/systemd/system",
        "/usr",
        "/usr/local/bin",
        "/etc/pezate",
        "/etc/pezate.d",
        "/etc/cron.d",
        "/etc/passwd",
        "/root",
        "/home/user",
        "/boot",
        "/etc/apt",
        "/etc/ld.so.conf.d",
    ] {
        let e = err(&one("allow", &format!("file_paths = {}", list(&[refused]))));
        assert_eq!(
            e,
            Error::at("refused_path", "allow.file_paths"),
            "{refused}"
        );
    }

    let e = err(&one("allow", "file_paths = [\"/srv/a\", \"/srv/a\"]"));
    assert_eq!(e, Error::at("duplicate_entry", "allow.file_paths"));
}

#[test]
fn directory_paths_rules() {
    for (t, k, field) in [
        ("approval", "signers", "approval.signers"),
        ("level_b", "sources", "level_b.sources"),
    ] {
        for good in ["/etc/pezate/x.d/", "/etc/pezate/x.d", "/etc/pezate/a/b/"] {
            ok(&one(t, &format!("{k} = {}", toml_string(good))));
        }
        for bad in [
            "",
            "/",
            "//",
            "etc/pezate/",
            "/etc/pezate//",
            "/etc/pezate/../x/",
            "/etc/./pezate/",
            "/etc/pezate/*/",
            "/etc/pe zate/",
        ] {
            let e = err(&one(t, &format!("{k} = {}", toml_string(bad))));
            assert_eq!(e, Error::at("bad_dir_path", field), "{k}: {bad:?}");
        }
    }
}

#[test]
fn trust_paths_must_be_inside_config_dir() {
    for (t, k, field, inside, outside) in [
        (
            "approval",
            "signers",
            "approval.signers",
            &[
                "/etc/pezate/signers.d/",
                "/etc/pezate/keys",
                "/etc/pezate/a/b/",
            ][..],
            &[
                "/srv/keys",
                "/etc/pezate",
                "/etc/pezate/",
                "/etc/pezatex/signers.d/",
                "/etc/pezate.d/",
                "/etc/nginx/signers.d/",
                "/var/lib/pezate/signers.d/",
                "/etc",
            ][..],
        ),
        (
            "level_b",
            "sources",
            "level_b.sources",
            &["/etc/pezate/sources.d/", "/etc/pezate/src"][..],
            &[
                "/srv/sources",
                "/etc/pezate",
                "/etc/pezate/",
                "/etc/pezatex/sources.d/",
                "/opt/pezate/sources.d/",
            ][..],
        ),
        (
            "ai",
            "ca_file",
            "ai.ca_file",
            &["/etc/pezate/ai-ca.pem", "/etc/pezate/ca/ai.pem"][..],
            &[
                "/etc/ssl/certs/ca.pem",
                "/etc/pezate",
                "/etc/pezatex/ai-ca.pem",
                "/etc/pezate.pem",
                "/srv/ai-ca.pem",
            ][..],
        ),
    ] {
        for p in inside {
            ok(&one(t, &format!("{k} = {}", toml_string(p))));
        }
        for p in outside {
            let e = err(&one(t, &format!("{k} = {}", toml_string(p))));
            assert_eq!(e, Error::at("outside_config_dir", field), "{k}: {p:?}");
        }
    }
}

/// The trust paths are safe from file steps only because the executor
/// refuses `/etc/pezate`. Keep that tied to its list.
#[test]
fn trust_paths_are_refused_places_for_file_steps() {
    let c = ok(EXAMPLE);
    let d = ok("");
    for p in [
        c.approval.signers.as_str(),
        c.level_b.sources.as_str(),
        c.ai.ca_file.as_deref().unwrap(),
        d.approval.signers.as_str(),
        d.level_b.sources.as_str(),
        "/etc/pezate/signers.d/new.pub",
        "/etc/pezate/sources.d/x.toml",
        "/etc/pezate/pezate.toml",
        "/etc/pezate/any/deep/path",
    ] {
        let p = p.trim_end_matches('/');
        assert!(pezate_plan_model::paths::refused(p), "{p}");
    }
    // And no file_paths entry may sit there.
    let e = err(&one("allow", "file_paths = [\"/etc/pezate/signers.d\"]"));
    assert_eq!(e, Error::at("refused_path", "allow.file_paths"));
}

#[test]
fn l3_can_be_disabled() {
    assert!(!ok(&one("level_b", "enabled = false")).level_b.enabled);
}

#[test]
fn snapshot_rules() {
    for (v, want) in [(1, 1), (365, 365), (30, 30)] {
        let c = ok(&one("snapshot", &format!("retain_days = {v}")));
        assert_eq!(c.snapshot.retain_days, want);
    }
    // Up to the rollback helper's window, in effect as written.
    for v in 1..=RETAIN_DAYS_MAX {
        let c = ok(&one("snapshot", &format!("retain_days = {v}")));
        assert_eq!(c.snapshot.retain_days_in_effect(), v);
        assert_eq!(c.snapshot.problem(), None, "{v}");
    }
    // Above it: accepted (never refused), read as the window, warned.
    for v in [RETAIN_DAYS_MAX + 1, 14, 30, 365] {
        let c = ok(&one("snapshot", &format!("retain_days = {v}")));
        assert_eq!(c.snapshot.retain_days, v);
        assert_eq!(c.snapshot.retain_days_in_effect(), RETAIN_DAYS_MAX);
        assert_eq!(
            c.snapshot.problem(),
            Some(Error::at(RETAIN_DAYS_ROUNDED, "snapshot.retain_days")),
            "{v}"
        );
    }
    // The default is in effect as it is.
    let c = ok("");
    assert_eq!(c.snapshot.retain_days_in_effect(), 7);
    assert_eq!(c.snapshot.problem(), None);
    assert_eq!(RETAIN_DAYS_MAX, 7);
    assert_eq!(RETAIN_DAYS_ROUNDED, "retain_days_rounded");
    for v in ["0", "366", "-1", "4294967303", "9223372036854775807"] {
        let e = err(&one("snapshot", &format!("retain_days = {v}")));
        assert_eq!(
            e,
            Error::at("bad_retain_days", "snapshot.retain_days"),
            "{v}"
        );
    }
    for good in ["root", "home", "data_1", "var-lib", "a.b"] {
        ok(&one("snapshot", &format!("config = {}", toml_string(good))));
    }
    let long = "a".repeat(65);
    for bad in [
        "",
        ".root",
        "-root",
        "ro ot",
        "ro/ot",
        "r\u{e9}",
        long.as_str(),
    ] {
        let e = err(&one("snapshot", &format!("config = {}", toml_string(bad))));
        assert_eq!(
            e,
            Error::at("bad_snapshot_config", "snapshot.config"),
            "{bad:?}"
        );
    }
}

#[test]
fn ai_numbers() {
    for v in [1, 30, 600] {
        assert_eq!(
            ok(&one("ai", &format!("timeout_sec = {v}"))).ai.timeout_sec,
            v
        );
    }
    for v in ["0", "601", "-5"] {
        let e = err(&one("ai", &format!("timeout_sec = {v}")));
        assert_eq!(e, Error::at("bad_timeout", "ai.timeout_sec"), "{v}");
    }
    for v in [0, 10] {
        assert_eq!(ok(&one("ai", &format!("retries = {v}"))).ai.retries, v);
    }
    for v in ["11", "-1"] {
        let e = err(&one("ai", &format!("retries = {v}")));
        assert_eq!(e, Error::at("bad_retries", "ai.retries"), "{v}");
    }
}

#[test]
fn ai_providers() {
    for (s, p) in [
        ("internal", AiProvider::Internal),
        ("local", AiProvider::Local),
        ("anthropic", AiProvider::Anthropic),
        ("openai", AiProvider::OpenAi),
    ] {
        assert_eq!(
            ok(&one("ai", &format!("provider = \"{s}\""))).ai.provider,
            Some(p)
        );
    }
    assert_eq!(code(&one("ai", "provider = \"open-ai\"")), "bad_toml");
}

#[test]
fn ai_endpoint_rules() {
    let long_ok = format!("https://h/{}", "a".repeat(2048 - 10));
    assert_eq!(long_ok.len(), 2048);
    for good in [
        "https://ai.internal.example:8443/v1",
        "https://10.0.0.5/v1",
        "https://[fd00::1]:8443",
        "https://h",
        long_ok.as_str(),
    ] {
        let c = ok(&one("ai", &format!("endpoint = {}", toml_string(good))));
        assert_eq!(c.ai.endpoint.as_deref(), Some(good));
    }
    let long_bad = format!("{long_ok}a");
    for bad in [
        "",
        "http://ai.internal.example/v1",
        "HTTPS://ai.internal.example/v1",
        "ftp://x",
        "https://",
        "https:///v1",
        "https://:8443/v1",
        "https://user:pass@ai.example/v1",
        "https://ai.example/v 1",
        "https://ai.\u{e9}xample/v1",
        "https://ai.example/\tv1",
        "ai.internal.example",
        long_bad.as_str(),
    ] {
        let e = err(&one("ai", &format!("endpoint = {}", toml_string(bad))));
        assert_eq!(e, Error::at("bad_endpoint", "ai.endpoint"), "{bad:?}");
    }
}

#[test]
fn ai_models_and_ca_file() {
    ok(&one("ai", "model = \"\""));
    ok(&one("ai", "model = \"claude-x.y\""));
    ok(&one("ai", "auditor_model = \"qwen3-8b\""));
    assert_eq!(
        err(&one("ai", "model = \"a b\"")),
        Error::at("bad_model", "ai.model")
    );
    assert_eq!(
        err(&one(
            "ai",
            &format!("auditor_model = \"{}\"", "m".repeat(257))
        )),
        Error::at("bad_model", "ai.auditor_model")
    );
    for good in ["/etc/pezate/ai-ca.pem", "/etc/pezate/ca/ai.pem"] {
        ok(&one("ai", &format!("ca_file = {}", toml_string(good))));
    }
    for bad in [
        "",
        "/",
        "ca.pem",
        "/etc/pezate/",
        "/etc/../ca.pem",
        "/etc/*.pem",
    ] {
        let e = err(&one("ai", &format!("ca_file = {}", toml_string(bad))));
        assert_eq!(e, Error::at("bad_ca_file", "ai.ca_file"), "{bad:?}");
    }
}

#[test]
fn scan_paths_rules() {
    let c = ok(&one(
        "scan",
        &format!(
            "paths = {}",
            list(&[
                "/usr/bin",
                "/home/*/bin",
                "/*/bin",
                "/opt/*/*/bin",
                "/srv/*"
            ])
        ),
    ));
    assert_eq!(c.scan.paths.len(), 5);
    ok(&one("scan", "paths = []"));
    for bad in [
        "",
        "/",
        "bin",
        "/usr/bin/",
        "/home/*x/bin",
        "/home/x*/bin",
        "/home/**/bin",
        "/home/../bin",
        "/home//bin",
        "/home/?/bin",
        "/home/[a]/bin",
    ] {
        let e = err(&one("scan", &format!("paths = {}", list(&[bad]))));
        assert_eq!(e, Error::at("bad_scan_path", "scan.paths"), "{bad:?}");
    }
    let e = err(&one("scan", "paths = [\"/bin\", \"/bin\"]"));
    assert_eq!(e, Error::at("duplicate_entry", "scan.paths"));
}

#[test]
fn notify_rules() {
    // pezate.toml is readable by every user and never holds a
    // secret. A Slack webhook URL is one, valid or not: refused, with a
    // text that points to the separate files.
    for value in [
        "https://hooks.slack.example/services/T/B/x",
        "http://hooks.example/x",
        "hooks.example",
        "https://a b",
    ] {
        let e = err(&one(
            "notify",
            &format!("slack_webhook = {}", toml_string(value)),
        ));
        assert_eq!(
            e,
            Error::at("secret_in_config", "notify.slack_webhook"),
            "{value:?}"
        );
        assert_eq!(e.hint(), Some(crate::SECRET_IN_CONFIG_HINT));
        let text = e.to_string();
        assert!(
            text.starts_with("secret_in_config (notify.slack_webhook): "),
            "{text}"
        );
        assert!(text.contains("/etc/pezate/notify.d"), "{text}");
        assert!(text.contains("never holds a secret"), "{text}");
        assert!(!text.contains("hooks"), "no file content: {text}");
    }
    // The empty value of the old key still reads, as in old examples.
    ok(&one("notify", "slack_webhook = \"\""));
    // Other codes carry no hint.
    assert_eq!(Error::at("bad_notify", "notify.email").hint(), None);
    assert_eq!(
        Error::at("bad_notify", "notify.email").to_string(),
        "bad_notify (notify.email)"
    );
    let c = ok(&one("notify", "email = \"ops@example.org\""));
    assert_eq!(c.notify.email, "ops@example.org");
    let c = ok("[notify]\njournal = false\nspool = false\n");
    assert!(!c.notify.journal && !c.notify.spool);
    let c = ok(&one("notify", "spool = false"));
    assert!(c.notify.journal && !c.notify.spool);
    let long = format!("{}@example.org", "a".repeat(250));
    for bad in ["a b@example.org", "ops@example.org\n", long.as_str()] {
        let e = err(&one("notify", &format!("email = {}", toml_string(bad))));
        assert_eq!(e, Error::at("bad_notify", "notify.email"), "{bad:?}");
    }
}

#[test]
fn notify_webhook_settings() {
    let c = ok(r#"[notify]
webhook = true
webhook_url_file = "/etc/pezate/notify.d/other.url"
webhook_key_file = "/etc/pezate/keys/other.key"
allowed_hosts = ["Hooks.Slack.com", "receiver.example.org"]
timeout_sec = 60
retries = 0
max_per_hour = 600
format = "slack"
include = ["packages", "cves"]
"#);
    let n = &c.notify;
    assert!(n.webhook);
    assert_eq!(n.webhook_url_file, "/etc/pezate/notify.d/other.url");
    assert_eq!(n.webhook_key_file, "/etc/pezate/keys/other.key");
    assert_eq!(
        n.allowed_hosts,
        [
            webhook::Host::Name("hooks.slack.com".into()),
            webhook::Host::Name("receiver.example.org".into())
        ]
    );
    assert_eq!((n.timeout_sec, n.retries, n.max_per_hour), (60, 0, 600));
    assert_eq!(n.format, NotifyFormat::Slack);
    assert_eq!(n.include, [NotifyInclude::Packages, NotifyInclude::Cves]);
    let c = ok(&one(
        "notify",
        "timeout_sec = 1\nretries = 5\nmax_per_hour = 1",
    ));
    assert_eq!(
        (
            c.notify.timeout_sec,
            c.notify.retries,
            c.notify.max_per_hour
        ),
        (1, 5, 1)
    );
    // Hosts may be listed while the webhook is off.
    let c = ok(&one("notify", "allowed_hosts = [\"hooks.example.org\"]"));
    assert!(!c.notify.webhook && c.notify.allowed_hosts.len() == 1);
    // A private literal needs allow_private.
    let c = ok(&one(
        "notify",
        "allow_private = true\nallowed_hosts = [\"10.0.0.5\", \"fd12::5\"]",
    ));
    assert!(c.notify.allow_private);
    assert_eq!(c.notify.allowed_hosts.len(), 2);
}

#[test]
fn notify_webhook_refusals() {
    let at = |kv: &str| err(&one("notify", kv));
    let f = |field| move |code| Error::at(code, field);
    let hosts = f("notify.allowed_hosts");
    // The webhook needs hosts.
    assert_eq!(at("webhook = true"), hosts("webhook_without_allowed_hosts"));
    assert_eq!(
        at("webhook = true\nallowed_hosts = []"),
        hosts("webhook_without_allowed_hosts")
    );
    for bad in [
        "",
        "*.slack.com",
        "hooks.slack.com.",
        "https://hooks.slack.com",
        "hooks.slack.com:443",
        "[fd12::5]",
        "127.1",
        "a b",
    ] {
        assert_eq!(
            at(&format!("allowed_hosts = {}", list(&[bad]))),
            hosts("bad_allowed_host"),
            "{bad:?}"
        );
    }
    // Literals: never without allow_private, never public or forbidden.
    for lit in ["10.0.0.5", "fd12::5"] {
        assert_eq!(
            at(&format!("allowed_hosts = {}", list(&[lit]))),
            hosts("bad_allowed_host"),
            "{lit}"
        );
    }
    for lit in [
        "8.8.8.8",
        "127.0.0.1",
        "169.254.169.254",
        "::1",
        "fd00:ec2::254",
    ] {
        assert_eq!(
            at(&format!(
                "allow_private = true\nallowed_hosts = {}",
                list(&[lit])
            )),
            hosts("bad_allowed_host"),
            "{lit}"
        );
    }
    assert_eq!(
        at("allowed_hosts = [\"a.example\", \"A.EXAMPLE\"]"),
        hosts("duplicate_entry")
    );
    let many: Vec<String> = (0..=webhook::MAX_ALLOWED_HOSTS)
        .map(|i| format!("h{i}.example"))
        .collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert_eq!(
        at(&format!("allowed_hosts = {}", list(&many))),
        hosts("too_many_entries")
    );
    // Ranges.
    for (kv, code, field) in [
        ("timeout_sec = 0", "bad_timeout", "notify.timeout_sec"),
        ("timeout_sec = 61", "bad_timeout", "notify.timeout_sec"),
        ("timeout_sec = -1", "bad_timeout", "notify.timeout_sec"),
        ("retries = -1", "bad_retries", "notify.retries"),
        ("retries = 6", "bad_retries", "notify.retries"),
        (
            "max_per_hour = 0",
            "bad_max_per_hour",
            "notify.max_per_hour",
        ),
        (
            "max_per_hour = 601",
            "bad_max_per_hour",
            "notify.max_per_hour",
        ),
        ("include = [\"hostnames\"]", "bad_include", "notify.include"),
        ("include = [\"cve\"]", "bad_include", "notify.include"),
        (
            "include = [\"cves\", \"cves\"]",
            "duplicate_entry",
            "notify.include",
        ),
    ] {
        assert_eq!(at(kv), Error::at(code, field), "{kv}");
    }
    // The secret files: strictly below /etc/pezate/, normalised, distinct.
    for (key, field) in [
        ("webhook_url_file", "notify.webhook_url_file"),
        ("webhook_key_file", "notify.webhook_key_file"),
    ] {
        for (bad, code) in [
            ("/tmp/webhook.url", "outside_config_dir"),
            ("/etc/pezatex/webhook.url", "outside_config_dir"),
            ("/etc/pezate", "outside_config_dir"),
            ("relative/webhook.url", "bad_path"),
            ("/etc/pezate/notify.d/../x", "bad_path"),
            ("/etc/pezate/notify.d/", "bad_path"),
            ("", "bad_path"),
        ] {
            assert_eq!(
                at(&format!("{key} = {}", toml_string(bad))),
                Error::at(code, field),
                "{key} {bad:?}"
            );
        }
    }
    assert_eq!(
        at("webhook_key_file = \"/etc/pezate/notify.d/webhook.url\""),
        Error::at("webhook_files_same", "notify.webhook_key_file")
    );
    // Unknown keys are refused, as everywhere.
    for kv in [
        "webhook_url = \"https://hooks.example.org/x\"",
        "insecure = true",
        "allowed_ports = [8443]",
        "proxy = \"http://proxy:3128\"",
    ] {
        assert_eq!(at(kv).code, "bad_toml", "{kv}");
    }
}

#[test]
fn rollback_mode() {
    assert_eq!(ok("[rollback]\n").rollback.mode, RollbackMode::Auto);
    assert_eq!(
        ok(&one("rollback", "mode = \"auto\"")).rollback.mode,
        RollbackMode::Auto
    );
    assert_eq!(
        ok(&one("rollback", "mode = \"manual\"")).rollback.mode,
        RollbackMode::Manual
    );
    let s = EXAMPLE.replace("mode = \"auto\" ", "mode = \"manual\" ");
    assert_eq!(ok(&s).rollback.mode, RollbackMode::Manual);
    for bad in [
        "mode = \"Auto\"",
        "mode = \"MANUAL\"",
        "mode = \"off\"",
        "mode = \"\"",
        "mode = true",
        "mode = 1",
        "mode = [\"auto\"]",
        "mode = { auto = {} }",
        "auto = true",
    ] {
        assert_eq!(code(&one("rollback", bad)), "bad_toml", "{bad}");
    }
    assert_eq!(code("rollback = \"manual\"\n"), "bad_toml");
    assert_eq!(code("[rollback.mode]\nx = 1\n"), "bad_toml");
}

#[test]
fn second_check_after_rules() {
    const F: &str = "healthcheck.second_check_after";
    let get = |v: &str| {
        ok(&one("healthcheck", &format!("second_check_after = {v}")))
            .healthcheck
            .second_check_after
    };
    let bad = |v: &str| err(&one("healthcheck", &format!("second_check_after = {v}")));
    assert_eq!(ok("[healthcheck]\n").healthcheck.second_check_after, 300);
    assert_eq!(SECOND_CHECK_DEFAULT_SECS, 300);
    for (v, want) in [
        ("300", 300),
        ("30", 30),
        ("86400", 86_400),
        ("\"5m\"", 300),
        ("\"30s\"", 30),
        ("\"90s\"", 90),
        ("\"1h\"", 3600),
        ("\"24h\"", 86_400),
        ("\"1440m\"", 86_400),
    ] {
        assert_eq!(get(v), want, "{v}");
    }
    // Below the lower bound, zero included: the second check cannot be
    // turned off or set to nothing.
    for v in ["0", "1", "29", "\"0s\"", "\"0m\"", "\"29s\"", "\"0h\""] {
        assert_eq!(bad(v), Error::at("second_check_too_short", F), "{v}");
    }
    for v in ["86401", "\"25h\"", "\"999999h\"", "9223372036854775807"] {
        assert_eq!(bad(v), Error::at("second_check_too_long", F), "{v}");
    }
    for v in [
        "-1",
        "-300",
        "300.0",
        "5e2",
        "true",
        "\"\"",
        "\"300\"",
        "\"5\"",
        "\"m\"",
        "\"5 m\"",
        "\" 5m\"",
        "\"5m \"",
        "\"5M\"",
        "\"5min\"",
        "\"1m30s\"",
        "\"1.5m\"",
        "\"+5m\"",
        "\"-5m\"",
        "\"05m\"",
        "\"5d\"",
        "\"1234567s\"",
        "\"\\u0665m\"",
        "[300]",
        "1979-05-27",
    ] {
        assert_eq!(bad(v), Error::at("bad_duration", F), "{v}");
    }
    assert_eq!(
        code(&one("healthcheck", "second_check_after = { s = 300 }")),
        "bad_toml"
    );
    assert_eq!(code(&one("healthcheck", "second_check = 300")), "bad_toml");
    assert_eq!(code("healthcheck = 300\n"), "bad_toml");
}

/// A deterministic linear congruential generator (Knuth's MMIX constants).
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

fn mutate(rng: &mut Lcg, base: &[u8]) -> Vec<u8> {
    let mut b = base.to_vec();
    let rounds = 1 + rng.below(3);
    for _ in 0..rounds {
        match rng.below(6) {
            // Flip one bit.
            0 if !b.is_empty() => {
                let i = rng.below(b.len());
                b[i] ^= 1 << rng.below(8);
            }
            // Replace one byte with an interesting one.
            1 if !b.is_empty() => {
                const BYTES: &[u8] = b"\"'[]{}=#.,\n\\ \t\x00\xff\xc3-*/0179";
                let i = rng.below(b.len());
                b[i] = BYTES[rng.below(BYTES.len())];
            }
            // Truncate.
            2 => {
                let n = rng.below(b.len() + 1);
                b.truncate(n);
            }
            // Duplicate a line.
            3 => {
                let lines: Vec<&[u8]> = b.split(|&c| c == b'\n').collect();
                let i = rng.below(lines.len());
                let mut out = Vec::with_capacity(b.len() * 2);
                for (j, l) in lines.iter().enumerate() {
                    out.extend_from_slice(l);
                    out.push(b'\n');
                    if j == i {
                        out.extend_from_slice(l);
                        out.push(b'\n');
                    }
                }
                b = out;
            }
            // Delete a line.
            4 => {
                let lines: Vec<&[u8]> = b.split(|&c| c == b'\n').collect();
                let i = rng.below(lines.len());
                let mut out = Vec::with_capacity(b.len());
                for (j, l) in lines.iter().enumerate() {
                    if j != i {
                        out.extend_from_slice(l);
                        out.push(b'\n');
                    }
                }
                b = out;
            }
            // Delete one byte.
            _ if !b.is_empty() => {
                let i = rng.below(b.len());
                b.remove(i);
            }
            _ => {}
        }
    }
    b
}

#[test]
fn mutated_examples_never_panic() {
    let mut rng = Lcg(0x5eed_c0f1_9000_0001);
    let base = EXAMPLE.as_bytes();
    let (mut accepted, mut refused) = (0usize, 0usize);
    for _ in 0..800 {
        let input = mutate(&mut rng, base);
        match parse(&input) {
            Ok(c) => {
                accepted += 1;
                // Whatever was accepted still respects the hard rules.
                assert_eq!(c.approval.mode, Mode::Manual);
                assert!((1..=365).contains(&c.snapshot.retain_days));
                assert!((1..=RETAIN_DAYS_MAX).contains(&c.snapshot.retain_days_in_effect()));
                assert!(c.healthcheck.second_check_after >= SECOND_CHECK_MIN_SECS);
                assert!(!c.allow.file_paths.iter().any(|p| p == "/"));
            }
            Err(e) => {
                refused += 1;
                assert!(!e.code.is_empty());
            }
        }
    }
    // The mutations reach both outcomes.
    assert!(accepted > 0 && refused > 0, "{accepted} {refused}");
}

#[test]
fn official_repositories() {
    // Absent: the sources the OS installed (decided by the executor).
    assert_eq!(ok("").repositories.official, None);
    assert_eq!(ok("[repositories]\n").repositories.official, None);
    let c = ok(EXAMPLE);
    assert_eq!(c.repositories.official.as_ref().map(Vec::len), Some(2));
    // Empty: nothing is official (every upgrade is marked); accepted.
    assert_eq!(
        ok("[repositories]\nofficial = []\n").repositories.official,
        Some(vec![])
    );
    for bad in ["a/b", "", "a b", "x\u{e9}"] {
        let s = format!("[repositories]\nofficial = [{bad:?}]\n");
        assert_eq!(code(&s), "bad_list_prefix", "{bad}");
    }
    assert_eq!(
        code("[repositories]\nofficial = [\"a\", \"a\"]\n"),
        "duplicate_entry"
    );
    assert_eq!(code("[repositories]\nofficial = \"a\"\n"), "bad_toml");
}

#[test]
fn healthcheck_profile_rules() {
    let hc = |body: &str| format!("[healthcheck]\n{body}\n");
    let c = ok(&hc(
        "profiles = [\"nginx\", \"api_2\", \"db-main\"]\nnet_profiles = [\"api_2\"]",
    ));
    let got: Vec<(&str, bool)> = c
        .healthcheck
        .profiles
        .iter()
        .map(|p| (p.name.as_str(), p.net))
        .collect();
    assert_eq!(got, [("nginx", false), ("api_2", true), ("db-main", false)]);
    assert_eq!(
        c.healthcheck.profiles[1].unit(),
        "pezate-healthcheck-net@api_2.service"
    );
    assert_eq!(
        c.healthcheck.profiles[0].unit(),
        "pezate-healthcheck@nginx.service"
    );
    assert!(ok(&hc("profiles = []")).healthcheck.profiles.is_empty());

    const P: &str = "healthcheck.profiles";
    const N: &str = "healthcheck.net_profiles";
    for bad in ["", "-x", "Nginx", "a.b", "a/b", "a b", "a@b", "\u{e9}"] {
        let e = err(&hc(&format!("profiles = [{bad:?}]")));
        assert_eq!(e, Error::at("bad_healthcheck_profile", P), "{bad:?}");
    }
    let long = "a".repeat(65);
    assert_eq!(
        err(&hc(&format!("profiles = [{long:?}]"))),
        Error::at("bad_healthcheck_profile", P)
    );
    assert_eq!(
        err(&hc("profiles = [\"a\", \"a\"]")),
        Error::at("duplicate_entry", P)
    );
    assert_eq!(
        err(&hc("profiles = [\"a\"]\nnet_profiles = [\"a\", \"a\"]")),
        Error::at("duplicate_entry", N)
    );
    assert_eq!(
        err(&hc("profiles = [\"a\"]\nnet_profiles = [\"b\"]")),
        Error::at("net_profile_not_listed", N)
    );
    assert_eq!(
        err(&hc("net_profiles = [\"b\"]")),
        Error::at("net_profile_not_listed", N)
    );
    assert_eq!(
        err(&hc("profiles = [\"a\"]\nnet_profiles = [\"-\"]")),
        Error::at("bad_healthcheck_profile", N)
    );
    let many: Vec<String> = (0..=MAX_HEALTHCHECK_PROFILES)
        .map(|i| format!("p{i}"))
        .collect();
    assert_eq!(
        err(&hc(&format!("profiles = {many:?}"))),
        Error::at("too_many_entries", P)
    );
    let most = &many[..MAX_HEALTHCHECK_PROFILES];
    assert_eq!(
        ok(&hc(&format!("profiles = {most:?}")))
            .healthcheck
            .profiles
            .len(),
        MAX_HEALTHCHECK_PROFILES
    );
    // Lists of names only; no tables, no other keys.
    assert_eq!(code(&hc("profiles = \"a\"")), "bad_toml");
    assert_eq!(code(&hc("profiles = [{ name = \"a\" }]")), "bad_toml");
    assert_eq!(code(&hc("net = [\"a\"]")), "bad_toml");
}

#[test]
fn settle_and_ignore_lists() {
    let hc = |body: &str| format!("[healthcheck]\n{body}\n");
    let d = ok("").healthcheck;
    assert_eq!(d.settle, SETTLE_DEFAULT_SECS);
    assert_eq!(SETTLE_DEFAULT_SECS, 60);
    assert!(d.ignore_ports.is_empty() && d.ignore_units.is_empty());
    for (v, want) in [("\"60s\"", 60), ("0", 0), ("300", 300), ("\"5m\"", 300)] {
        assert_eq!(
            ok(&hc(&format!("settle = {v}"))).healthcheck.settle,
            want,
            "{v}"
        );
    }
    const S: &str = "healthcheck.settle";
    for (v, c) in [
        ("301", "settle_too_long"),
        ("\"6m\"", "settle_too_long"),
        ("-1", "bad_duration"),
        ("\"1m30s\"", "bad_duration"),
        ("1.5", "bad_duration"),
    ] {
        assert_eq!(err(&hc(&format!("settle = {v}"))), Error::at(c, S), "{v}");
    }
    let c = ok(&hc(
        "ignore_ports = [8080, 22]\nignore_units = [\"b.service\", \"a.timer\"]",
    ))
    .healthcheck;
    assert_eq!(c.ignore_ports, vec![22, 8080]);
    assert_eq!(c.ignore_units, vec!["a.timer", "b.service"]);
    const P: &str = "healthcheck.ignore_ports";
    for (v, c) in [
        ("[0]", "bad_port"),
        ("[65536]", "bad_port"),
        ("[-22]", "bad_port"),
        ("[22, 22]", "duplicate_entry"),
    ] {
        assert_eq!(
            err(&hc(&format!("ignore_ports = {v}"))),
            Error::at(c, P),
            "{v}"
        );
    }
    assert_eq!(code(&hc("ignore_ports = [\"22\"]")), "bad_toml");
    let many: Vec<String> = (1..=MAX_IGNORED as u32 + 1)
        .map(|p| p.to_string())
        .collect();
    assert_eq!(
        err(&hc(&format!("ignore_ports = [{}]", many.join(",")))),
        Error::at("too_many_entries", P)
    );
    const U: &str = "healthcheck.ignore_units";
    for v in [
        "[\"nginx\"]",
        "[\"../x.service\"]",
        "[\"a b.service\"]",
        "[\"\"]",
    ] {
        assert_eq!(
            err(&hc(&format!("ignore_units = {v}"))),
            Error::at("bad_unit_name", U),
            "{v}"
        );
    }
    assert_eq!(
        err(&hc("ignore_units = [\"a.service\", \"a.service\"]")),
        Error::at("duplicate_entry", U)
    );
    let many: Vec<String> = (0..=MAX_IGNORED)
        .map(|i| format!("\"u{i}.service\""))
        .collect();
    assert_eq!(
        err(&hc(&format!("ignore_units = [{}]", many.join(",")))),
        Error::at("too_many_entries", U)
    );
}

#[test]
fn custom_packages() {
    // Absent: mark (the second stage), with or without the table.
    for t in ["", "[repositories]\n", "[repositories]\nofficial = []\n"] {
        assert_eq!(
            ok(t).repositories.custom_packages,
            CustomPackages::Mark,
            "{t}"
        );
    }
    let c = ok("[repositories]\ncustom_packages = \"mark\"\n");
    assert_eq!(c.repositories.custom_packages, CustomPackages::Mark);
    let c = ok("[repositories]\ncustom_packages = \"refuse\"\n");
    assert_eq!(c.repositories.custom_packages, CustomPackages::Refuse);
    assert_eq!(c.repositories.official, None);
    assert_eq!(CustomPackages::Refuse.as_str(), "refuse");
    assert_eq!(CustomPackages::Mark.as_str(), "mark");
    // Anything else refuses the file: no other word, case or type.
    for v in [
        "\"Refuse\"",
        "\"REFUSE\"",
        "\"deny\"",
        "\"\"",
        "\" refuse\"",
        "\"ask\"",
        "true",
        "1",
        "[\"refuse\"]",
    ] {
        let s = format!("[repositories]\ncustom_packages = {v}\n");
        assert_eq!(code(&s), "bad_toml", "{v}");
    }
    // Only in [repositories].
    assert_eq!(
        code("[approval]\ncustom_packages = \"refuse\"\n"),
        "bad_toml"
    );
}

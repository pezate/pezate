// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the fixed operations of Level-A: the shape, the grammar of each
//! value, the rules over a procedure, and the tables themselves.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::fmt::Write;

use super::*;
use crate::{
    canonical, parse, validate, CheckKind, CheckStep, Context, ModuleBlockStep, Procedure,
    SshdOptionStep, SysctlStep, UnitAction, UnitStep, SCHEMA,
};
use pezate_pkgver::Format;

const CTX: Context = Context {
    format: Format::Deb,
};
const CVE: &str = "CVE-2024-6387";

fn sshd(key: &str, value: &str) -> Step {
    Step::SshdOption(SshdOptionStep {
        key: key.into(),
        value: value.into(),
        cves: vec![CVE.into()],
    })
}

fn sysctl(key: &str, value: &str) -> Step {
    Step::Sysctl(SysctlStep {
        key: key.into(),
        value: value.into(),
        cves: vec![CVE.into()],
    })
}

fn module(m: &str) -> Step {
    Step::ModuleBlock(ModuleBlockStep {
        module: m.into(),
        cves: vec![CVE.into()],
    })
}

fn reload(unit: &str) -> Step {
    Step::Unit(UnitStep {
        action: UnitAction::Reload,
        name: unit.into(),
    })
}

fn active(unit: &str) -> Step {
    Step::Check(CheckStep {
        kind: CheckKind::UnitActive,
        name: Some(unit.into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    })
}

fn proc_of(steps: Vec<Step>) -> Procedure {
    let mut all = vec![Step::Snapshot {}];
    all.extend(steps);
    Procedure {
        schema: SCHEMA.into(),
        plan_id: "pp-20261124-0001".into(),
        host_id: "0123456789abcdef0123456789abcdef".into(),
        created_at: "2026-11-24T03:00:00Z".into(),
        expires_at: "2026-11-25T03:00:00Z".into(),
        inventory_hash: format!("sha256:{}", "a".repeat(64)),
        steps: all,
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    }
}

/// An sshd step with its reload and check, as a valid procedure needs.
fn with_reload(mut steps: Vec<Step>) -> Procedure {
    steps.push(reload("ssh.service"));
    steps.push(active("ssh.service"));
    proc_of(steps)
}

fn code(p: &Procedure) -> &'static str {
    match validate(p, &CTX) {
        Ok(()) => "ok",
        Err(e) => e.code,
    }
}

fn sshd_code(key: &str, value: &str) -> &'static str {
    code(&with_reload(vec![sshd(key, value)]))
}

fn sysctl_code(key: &str, value: &str) -> &'static str {
    code(&proc_of(vec![sysctl(key, value)]))
}

#[test]
fn the_three_shapes_round_trip() {
    let p = with_reload(vec![
        sshd("LoginGraceTime", "0"),
        sysctl("kernel.unprivileged_bpf_disabled", "2"),
        module("dccp"),
    ]);
    assert_eq!(code(&p), "ok");
    let bytes = canonical(&p).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    assert!(text.contains(
        r#"{"cves":["CVE-2024-6387"],"key":"LoginGraceTime","op":"sshd_option","value":"0"}"#
    ));
    assert!(text.contains(
        r#"{"cves":["CVE-2024-6387"],"key":"kernel.unprivileged_bpf_disabled","op":"sysctl","value":"2"}"#
    ));
    assert!(text.contains(r#"{"cves":["CVE-2024-6387"],"module":"dccp","op":"module_block"}"#));
    assert_eq!(parse(&bytes).unwrap(), p);
}

/// The canonical bytes of a valid procedure with `step` (JSON text) in
/// place of its second step.
fn with_step_json(step: &str) -> Vec<u8> {
    let p = with_reload(vec![sshd("LoginGraceTime", "0")]);
    let text = String::from_utf8(canonical(&p).unwrap()).unwrap();
    let old = r#"{"cves":["CVE-2024-6387"],"key":"LoginGraceTime","op":"sshd_option","value":"0"}"#;
    assert!(text.contains(old));
    text.replace(old, step).into_bytes()
}

#[test]
fn shape_is_strict() {
    let ok = r#"{"cves":["CVE-2024-6387"],"key":"LoginGraceTime","op":"sshd_option","value":"0"}"#;
    assert!(parse(&with_step_json(ok)).is_ok());
    for bad in [
        // An unknown field.
        r#"{"cves":["CVE-2024-6387"],"key":"LoginGraceTime","op":"sshd_option","path":"/etc/x","value":"0"}"#,
        // A number, not a string.
        r#"{"cves":["CVE-2024-6387"],"key":"LoginGraceTime","op":"sshd_option","value":0}"#,
        // No cves field.
        r#"{"key":"LoginGraceTime","op":"sshd_option","value":"0"}"#,
        // No value.
        r#"{"cves":["CVE-2024-6387"],"key":"LoginGraceTime","op":"sshd_option"}"#,
        // A module step with a key.
        r#"{"cves":["CVE-2024-6387"],"key":"dccp","op":"module_block"}"#,
        // A module step with a value.
        r#"{"cves":["CVE-2024-6387"],"module":"dccp","op":"module_block","value":"1"}"#,
        // A sysctl step with a module.
        r#"{"cves":["CVE-2024-6387"],"key":"fs.suid_dumpable","module":"dccp","op":"sysctl","value":"0"}"#,
        // Another op name.
        r#"{"cves":["CVE-2024-6387"],"key":"LoginGraceTime","op":"sshd","value":"0"}"#,
        r#"{"cves":["CVE-2024-6387"],"key":"LoginGraceTime","op":"SshdOption","value":"0"}"#,
    ] {
        assert_eq!(
            parse(&with_step_json(bad)).unwrap_err().code,
            "bad_json",
            "{bad}"
        );
    }
}

#[test]
fn cves_are_required_and_checked() {
    let mut s = SshdOptionStep {
        key: "LoginGraceTime".into(),
        value: "0".into(),
        cves: vec![],
    };
    assert_eq!(
        code(&with_reload(vec![Step::SshdOption(s.clone())])),
        "no_cves"
    );
    s.cves = vec!["CVE-24-1".into()];
    assert_eq!(
        code(&with_reload(vec![Step::SshdOption(s.clone())])),
        "bad_cve"
    );
    s.cves = (0..65).map(|i| format!("CVE-2026-{:05}", i)).collect();
    assert_eq!(
        code(&with_reload(vec![Step::SshdOption(s)])),
        "too_many_cves"
    );
    let m = ModuleBlockStep {
        module: "dccp".into(),
        cves: vec![],
    };
    assert_eq!(code(&proc_of(vec![Step::ModuleBlock(m)])), "no_cves");
    let k = SysctlStep {
        key: "fs.suid_dumpable".into(),
        value: "0".into(),
        cves: vec![],
    };
    assert_eq!(code(&proc_of(vec![Step::Sysctl(k)])), "no_cves");
}

#[test]
fn keys_are_spelled_exactly() {
    for key in [
        "logingracetime",
        "LOGINGRACETIME",
        "LoginGracetime",
        " LoginGraceTime",
        "LoginGraceTime ",
        "Match",
        "Include",
        "ForceCommand",
        "AuthorizedKeysCommand",
        "PasswordAuthentication",
        "KbdInteractiveAuthentication",
        "ChallengeResponseAuthentication",
        "",
    ] {
        assert_eq!(sshd_code(key, "no"), FIXED_KEY_NOT_IN_TABLE, "{key:?}");
    }
    for key in [
        "kernel/unprivileged_bpf_disabled",
        "Kernel.unprivileged_bpf_disabled",
        "kernel.core_pattern",
        "kernel.modprobe",
        "user.max_user_namespaces",
        "net.ipv4.conf.eth0.accept_redirects",
        "net.ipv4.conf.*.accept_redirects",
    ] {
        assert_eq!(sysctl_code(key, "0"), FIXED_KEY_NOT_IN_TABLE, "{key:?}");
    }
    for m in [
        "DCCP",
        "n-hdlc",
        "squashfs",
        "nf_tables",
        "usb_storage",
        "dccp ",
        "",
    ] {
        assert_eq!(
            code(&proc_of(vec![module(m)])),
            FIXED_KEY_NOT_IN_TABLE,
            "{m:?}"
        );
    }
}

#[test]
fn injection_shaped_values_are_refused() {
    for v in [
        "0\nForceCommand /bin/sh",
        "0\n",
        "0\r",
        "0 ",
        " 0",
        "0 # comment",
        "#0",
        "%h",
        "0%",
        "0\0",
        "\"0\"",
        "0\\",
        "0\t",
        "'0'",
        "0;",
        "0/",
        "0\u{200b}",
        "\u{ff10}",
        "",
    ] {
        assert_eq!(sshd_code("LoginGraceTime", v), BAD_FIXED_VALUE, "{v:?}");
        assert_eq!(
            sysctl_code("kernel.unprivileged_bpf_disabled", v),
            BAD_FIXED_VALUE,
            "{v:?}"
        );
    }
    let long = "-".to_string() + &"a".repeat(MAX_FIXED_VALUE);
    assert_eq!(sshd_code("Ciphers", &long), BAD_FIXED_VALUE);
    // Well formed, but no grammar takes it.
    assert_eq!(sshd_code("PermitTunnel", "no,yes"), FIXED_VALUE_NOT_ALLOWED);
}

#[test]
fn sshd_grammar_bounds() {
    let cases: &[(&str, &str, bool)] = &[
        ("LoginGraceTime", "0", true),
        ("LoginGraceTime", "600", true),
        ("LoginGraceTime", "601", false),
        ("LoginGraceTime", "00", false),
        ("LoginGraceTime", "01", false),
        ("LoginGraceTime", "-1", false),
        ("LoginGraceTime", "2m", false),
        ("LoginGraceTime", "10000", false),
        ("MaxAuthTries", "1", true),
        ("MaxAuthTries", "6", true),
        ("MaxAuthTries", "0", false),
        ("MaxAuthTries", "7", false),
        ("MaxStartups", "10", true),
        ("MaxStartups", "1000", true),
        ("MaxStartups", "0", false),
        ("MaxStartups", "1001", false),
        ("MaxStartups", "10:30:100", true),
        ("MaxStartups", "100:30:100", true),
        ("MaxStartups", "101:30:100", false),
        ("MaxStartups", "10:101:100", false),
        ("MaxStartups", "10:0:100", false),
        ("MaxStartups", "10:30", false),
        ("MaxStartups", "10:30:100:1", false),
        ("MaxStartups", "10::100", false),
        ("PermitRootLogin", "prohibit-password", true),
        ("PermitRootLogin", "no", false),
        ("PermitRootLogin", "without-password", false),
        ("PermitRootLogin", "yes", false),
        ("PermitRootLogin", "forced-commands-only", false),
        ("X11Forwarding", "no", true),
        ("X11Forwarding", "No", false),
        ("X11Forwarding", "yes", false),
        ("AllowTcpForwarding", "no", true),
        ("AllowTcpForwarding", "local", false),
        ("AllowAgentForwarding", "no", true),
        ("AllowStreamLocalForwarding", "no", true),
        ("PermitTunnel", "no", true),
        ("PermitTunnel", "point-to-point", false),
        ("Ciphers", "-chacha20-poly1305@openssh.com", true),
        ("Ciphers", "-chacha20-poly1305@openssh.com,aes128-cbc", true),
        ("Ciphers", "chacha20-poly1305@openssh.com", false),
        ("Ciphers", "+aes128-cbc", false),
        ("Ciphers", "^aes128-cbc", false),
        ("Ciphers", "-", false),
        ("Ciphers", "-aes128-cbc,", false),
        ("Ciphers", "-aes128-cbc,aes128-cbc", false),
        ("Ciphers", "-aes256-gcm@openssh.com", false),
        ("Ciphers", "-aes*", false),
        (
            "MACs",
            "-hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com",
            true,
        ),
        ("MACs", "-hmac-sha2-256", false),
        ("MACs", "-aes128-cbc", false),
        ("KexAlgorithms", "-diffie-hellman-group14-sha1", true),
        ("KexAlgorithms", "-curve25519-sha256", false),
    ];
    for &(key, value, ok) in cases {
        let want = if ok { "ok" } else { FIXED_VALUE_NOT_ALLOWED };
        let got = sshd_code(key, value);
        assert!(
            got == want || (!ok && got == BAD_FIXED_VALUE),
            "{key} {value:?}: {got}"
        );
    }
    // Every weak name together is still at most MAX_REMOVED_NAMES.
    for w in [WEAK_CIPHERS, WEAK_MACS, WEAK_KEX] {
        assert!(w.len() <= MAX_REMOVED_NAMES);
    }
    let all_macs = format!("-{}", WEAK_MACS.join(","));
    assert_eq!(sshd_code("MACs", &all_macs), "ok");
}

#[test]
fn sysctl_values_are_only_the_allowed_ones() {
    for e in SYSCTL_TABLE {
        for v in e.allowed {
            assert_eq!(sysctl_code(e.key, v), "ok", "{} {v}", e.key);
        }
        for v in e.order.iter().filter(|v| !e.allowed.contains(v)) {
            assert_eq!(
                sysctl_code(e.key, v),
                FIXED_VALUE_NOT_ALLOWED,
                "{} {v}",
                e.key
            );
        }
        for v in ["02", "-2", "2.0", "0x2", "99"] {
            assert_eq!(
                sysctl_code(e.key, v),
                FIXED_VALUE_NOT_ALLOWED,
                "{} {v}",
                e.key
            );
        }
    }
}

#[test]
fn a_key_only_once() {
    let p = with_reload(vec![
        sshd("LoginGraceTime", "0"),
        sshd("LoginGraceTime", "30"),
    ]);
    assert_eq!(code(&p), DUPLICATE_FIXED_KEY);
    let p = proc_of(vec![
        sysctl("fs.suid_dumpable", "0"),
        sysctl("fs.suid_dumpable", "0"),
    ]);
    assert_eq!(code(&p), DUPLICATE_FIXED_KEY);
    let p = proc_of(vec![module("dccp"), module("rds"), module("dccp")]);
    let e = validate(&p, &CTX).unwrap_err();
    assert_eq!((e.code, e.step), (DUPLICATE_FIXED_KEY, Some(3)));
}

#[test]
fn at_most_sixteen_fixed_steps() {
    let steps: Vec<Step> = MODULE_TABLE[..MAX_FIXED_STEPS]
        .iter()
        .map(|m| module(m))
        .collect();
    assert_eq!(code(&proc_of(steps.clone())), "ok");
    let mut more = steps;
    more.push(module(MODULE_TABLE[MAX_FIXED_STEPS]));
    assert_eq!(code(&proc_of(more)), TOO_MANY_FIXED_STEPS);
}

#[test]
fn sshd_option_needs_a_reload_then_a_check() {
    let s = || sshd("LoginGraceTime", "0");
    let cases: Vec<(Vec<Step>, &str)> = vec![
        (vec![s()], SSHD_OPTION_NEEDS_RELOAD),
        (vec![s(), reload("ssh.service")], SSHD_OPTION_NEEDS_RELOAD),
        (vec![s(), active("ssh.service")], SSHD_OPTION_NEEDS_RELOAD),
        // The reload before the option does not count.
        (
            vec![reload("ssh.service"), s(), active("ssh.service")],
            SSHD_OPTION_NEEDS_RELOAD,
        ),
        // The check before the reload does not count.
        (
            vec![s(), active("ssh.service"), reload("ssh.service")],
            SSHD_OPTION_NEEDS_RELOAD,
        ),
        // Not the ssh unit, or another unit checked.
        (
            vec![s(), reload("nginx.service"), active("nginx.service")],
            SSHD_OPTION_NEEDS_RELOAD,
        ),
        (
            vec![s(), reload("ssh.service"), active("sshd.service")],
            SSHD_OPTION_NEEDS_RELOAD,
        ),
        (
            vec![s(), reload("ssh.socket"), active("ssh.socket")],
            SSHD_OPTION_NEEDS_RELOAD,
        ),
        // A restart is not a reload.
        (
            vec![
                s(),
                Step::Unit(UnitStep {
                    action: UnitAction::Restart,
                    name: "ssh.service".into(),
                }),
                active("ssh.service"),
            ],
            SSHD_OPTION_NEEDS_RELOAD,
        ),
        // A second option after the reload needs its own.
        (
            vec![
                s(),
                reload("ssh.service"),
                sshd("MaxAuthTries", "3"),
                active("ssh.service"),
            ],
            SSHD_OPTION_NEEDS_RELOAD,
        ),
        (
            vec![s(), reload("ssh.service"), active("ssh.service")],
            "ok",
        ),
        (
            vec![s(), reload("sshd.service"), active("sshd.service")],
            "ok",
        ),
        // Other fixed steps need no reload.
        (vec![sysctl("fs.suid_dumpable", "0"), module("dccp")], "ok"),
    ];
    for (steps, want) in cases {
        assert_eq!(code(&proc_of(steps.clone())), want, "{steps:?}");
    }
}

#[test]
fn stricter_follows_the_order() {
    let bpf = sysctl_entry("kernel.unprivileged_bpf_disabled").unwrap();
    assert_eq!(bpf.stricter("0", "2"), Some(true));
    assert_eq!(bpf.stricter("2", "2"), Some(false));
    // 1 is stricter than 2 (and cannot be undone): never "loosen" to 2.
    assert_eq!(bpf.stricter("1", "2"), Some(false));
    assert_eq!(bpf.stricter("7", "2"), None);
    let dump = sysctl_entry("fs.suid_dumpable").unwrap();
    assert_eq!(dump.stricter("1", "0"), Some(true));
    assert_eq!(dump.stricter("2", "0"), Some(true));
    assert_eq!(dump.stricter("0", "0"), Some(false));
    let perf = sysctl_entry("kernel.perf_event_paranoid").unwrap();
    assert_eq!(perf.stricter("-1", "2"), Some(true));
    assert_eq!(perf.stricter("3", "2"), Some(false));
    assert_eq!(perf.stricter("4", "2"), None);
}

/// Values that cannot be set back before a reboot. None may be in a
/// table.
const NOT_UNDOABLE: &[(&str, &str)] = &[
    ("kernel.unprivileged_bpf_disabled", "1"),
    ("kernel.yama.ptrace_scope", "3"),
    ("kernel.modules_disabled", "1"),
    ("kernel.kexec_load_disabled", "1"),
    ("kernel.io_uring_disabled", "2"),
];

/// Keys that lead to root code, lock people out or stop the system's own
/// units. None may be in a table.
const NEVER_SSHD: &[&str] = &[
    "Match",
    "Include",
    "AuthorizedKeysCommand",
    "AuthorizedKeysCommandUser",
    "AuthorizedKeysFile",
    "AuthorizedPrincipalsCommand",
    "AuthorizedPrincipalsFile",
    "ForceCommand",
    "ChrootDirectory",
    "Subsystem",
    "PermitUserEnvironment",
    "SetEnv",
    "AcceptEnv",
    "TrustedUserCAKeys",
    "RevokedKeys",
    "HostKey",
    "PidFile",
    "ListenAddress",
    "Port",
    "AllowUsers",
    "AllowGroups",
    "DenyUsers",
    "DenyGroups",
    "PasswordAuthentication",
    "KbdInteractiveAuthentication",
    "ChallengeResponseAuthentication",
    "PubkeyAuthentication",
    "UsePAM",
];
const NEVER_SYSCTL: &[&str] = &[
    "kernel.core_pattern",
    "kernel.core_pipe_limit",
    "kernel.modprobe",
    "kernel.hotplug",
    "kernel.poweroff_cmd",
    "kernel.modules_disabled",
    "kernel.randomize_va_space",
    "kernel.sysrq",
    "user.max_user_namespaces",
    "net.ipv4.ip_forward",
    "fs.binfmt_misc.register",
];
const NEVER_MODULE: &[&str] = &[
    "squashfs",
    "nf_tables",
    "usb_storage",
    "ext4",
    "xfs",
    "btrfs",
    "overlay",
    "loop",
    "dm_mod",
    "virtio_blk",
    "nvme",
    "ahci",
];
/// Strong algorithms that must remain whatever is removed.
const KEEP: &[&str] = &[
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-ctr",
    "aes256-ctr",
    "hmac-sha2-256",
    "hmac-sha2-512",
    "umac-128@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "sntrup761x25519-sha512@openssh.com",
    "diffie-hellman-group16-sha512",
];

#[test]
fn tables_hold_nothing_dangerous() {
    for (k, v) in NOT_UNDOABLE {
        assert!(
            sysctl_entry(k).is_none_or(|e| !e.allowed.contains(v)),
            "{k}={v} cannot be undone before a reboot"
        );
    }
    for k in NEVER_SSHD {
        assert!(sshd_entry(k).is_none(), "{k}");
    }
    for k in NEVER_SYSCTL {
        assert!(sysctl_entry(k).is_none(), "{k}");
    }
    for m in NEVER_MODULE {
        assert!(!is_blockable_module(m), "{m}");
    }
    for w in [WEAK_CIPHERS, WEAK_MACS, WEAK_KEX] {
        for k in KEEP {
            assert!(!w.contains(k), "{k} must never be removable");
        }
    }
    // The fixed alphabet is enough for every allowed value.
    for e in SYSCTL_TABLE {
        assert!(!e.allowed.is_empty(), "{}", e.key);
        for v in e.allowed {
            assert!(e.order.contains(v), "{} {v}", e.key);
            assert!(check_alphabet(v).is_ok());
        }
        let mut o = e.order.to_vec();
        o.sort_unstable();
        o.dedup();
        assert_eq!(o.len(), e.order.len(), "{}", e.key);
    }
    for m in MODULE_TABLE {
        assert!(!m.is_empty() && m.len() <= 56);
        assert!(m
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'));
    }
}

/// Every entry of every table, one per line.
fn render() -> String {
    let mut out = String::new();
    for e in SSHD_TABLE {
        let g = match e.grammar {
            SshdGrammar::Integer { min, max } => format!("integer {min}..={max}"),
            SshdGrammar::MaxStartups => "max_startups".to_string(),
            SshdGrammar::OneOf(w) => format!("one of {}", w.join(" ")),
            SshdGrammar::Remove(w) => format!("remove {}", w.join(" ")),
        };
        let _ = writeln!(out, "sshd {} {g}", e.key);
    }
    for e in SYSCTL_TABLE {
        let _ = writeln!(
            out,
            "sysctl {} allowed {} order {}",
            e.key,
            e.allowed.join(" "),
            e.order.join(" ")
        );
    }
    for m in MODULE_TABLE {
        let _ = writeln!(out, "module {m}");
    }
    let _ = writeln!(
        out,
        "max_steps {MAX_FIXED_STEPS} max_value {MAX_FIXED_VALUE} max_removed {MAX_REMOVED_NAMES}"
    );
    let _ = writeln!(out, "ssh_units {}", SSH_UNITS.join(" "));
    out
}

/// The tables, pinned. A change here changes what pezate may do as root
/// on every host: it needs a security review before this test is updated.
const PINNED: &str = "\
sshd LoginGraceTime integer 0..=600
sshd MaxStartups max_startups
sshd MaxAuthTries integer 1..=6
sshd PermitRootLogin one of prohibit-password
sshd X11Forwarding one of no
sshd AllowTcpForwarding one of no
sshd AllowAgentForwarding one of no
sshd AllowStreamLocalForwarding one of no
sshd PermitTunnel one of no
sshd Ciphers remove chacha20-poly1305@openssh.com aes128-cbc aes192-cbc aes256-cbc 3des-cbc
sshd MACs remove hmac-sha2-256-etm@openssh.com hmac-sha2-512-etm@openssh.com umac-128-etm@openssh.com umac-64-etm@openssh.com hmac-sha1-etm@openssh.com umac-64@openssh.com hmac-sha1
sshd KexAlgorithms remove diffie-hellman-group1-sha1 diffie-hellman-group14-sha1 diffie-hellman-group-exchange-sha1
sysctl kernel.unprivileged_bpf_disabled allowed 2 order 0 2 1
sysctl kernel.unprivileged_userns_clone allowed 0 order 1 0
sysctl kernel.apparmor_restrict_unprivileged_userns allowed 1 order 0 1
sysctl kernel.kptr_restrict allowed 1 2 order 0 1 2
sysctl kernel.dmesg_restrict allowed 1 order 0 1
sysctl kernel.yama.ptrace_scope allowed 1 2 order 0 1 2 3
sysctl kernel.perf_event_paranoid allowed 2 3 order -1 0 1 2 3
sysctl vm.unprivileged_userfaultfd allowed 0 order 1 0
sysctl net.core.bpf_jit_harden allowed 2 order 0 1 2
sysctl net.ipv4.conf.all.accept_redirects allowed 0 order 1 0
sysctl net.ipv4.conf.default.accept_redirects allowed 0 order 1 0
sysctl net.ipv4.conf.all.send_redirects allowed 0 order 1 0
sysctl net.ipv4.conf.default.send_redirects allowed 0 order 1 0
sysctl net.ipv4.conf.all.accept_source_route allowed 0 order 1 0
sysctl net.ipv4.conf.default.accept_source_route allowed 0 order 1 0
sysctl net.ipv6.conf.all.accept_redirects allowed 0 order 1 0
sysctl net.ipv6.conf.default.accept_redirects allowed 0 order 1 0
sysctl net.ipv4.tcp_syncookies allowed 1 order 0 1
sysctl fs.protected_symlinks allowed 1 order 0 1
sysctl fs.protected_hardlinks allowed 1 order 0 1
sysctl fs.protected_fifos allowed 1 2 order 0 1 2
sysctl fs.protected_regular allowed 1 2 order 0 1 2
sysctl fs.suid_dumpable allowed 0 order 1 2 0
module dccp
module sctp
module rds
module tipc
module n_hdlc
module ksmbd
module cramfs
module freevxfs
module jffs2
module hfs
module hfsplus
module udf
module vivid
module atm
module ax25
module netrom
module rose
module x25
module appletalk
module can
max_steps 16 max_value 256 max_removed 16
ssh_units ssh.service sshd.service
";

#[test]
fn tables_are_pinned() {
    assert_eq!(
        render(),
        PINNED,
        "a fixed table changed: this needs a security review before the \
         pinned text is updated"
    );
}

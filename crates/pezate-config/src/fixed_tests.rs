// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `[allow] sshd_options`, `sysctl_keys` and `modules_block`: the
//! configuration only narrows the fixed tables of the source.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use pezate_plan_model::fixed::{MODULE_TABLE, SSHD_TABLE, SYSCTL_TABLE};

fn allow_of(body: &str) -> Result<Allow, Error> {
    parse(format!("[allow]\n{body}\n").as_bytes()).map(|c| c.allow)
}

/// A TOML array of `names`.
fn array(names: &[&str]) -> String {
    let quoted: Vec<String> = names.iter().map(|n| format!("{n:?}")).collect();
    format!("[{}]", quoted.join(", "))
}

#[test]
fn empty_by_default() {
    let a = parse(b"").unwrap().allow;
    assert!(a.sshd_options.is_empty());
    assert!(a.sysctl_keys.is_empty());
    assert!(a.modules_block.is_empty());
}

#[test]
fn the_whole_table_is_accepted_and_kept() {
    let sshd: Vec<&str> = SSHD_TABLE.iter().map(|e| e.key).collect();
    let sysctl: Vec<&str> = SYSCTL_TABLE.iter().map(|e| e.key).collect();
    let a = allow_of(&format!(
        "sshd_options = {}\nsysctl_keys = {}\nmodules_block = {}",
        array(&sshd),
        array(&sysctl),
        array(MODULE_TABLE)
    ))
    .unwrap();
    assert_eq!(a.sshd_options, sshd);
    assert_eq!(a.sysctl_keys, sysctl);
    assert_eq!(a.modules_block, MODULE_TABLE);
}

#[test]
fn a_part_of_the_table_narrows_it() {
    let a = allow_of(
        "sshd_options = [\"LoginGraceTime\"]\n\
         sysctl_keys = [\"kernel.unprivileged_bpf_disabled\"]\n\
         modules_block = [\"dccp\", \"n_hdlc\"]",
    )
    .unwrap();
    assert_eq!(a.sshd_options, ["LoginGraceTime"]);
    assert_eq!(a.sysctl_keys, ["kernel.unprivileged_bpf_disabled"]);
    assert_eq!(a.modules_block, ["dccp", "n_hdlc"]);
}

#[test]
fn names_outside_the_table_are_refused() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "sshd_options",
            "PasswordAuthentication",
            "allow.sshd_options",
        ),
        ("sshd_options", "ForceCommand", "allow.sshd_options"),
        ("sshd_options", "Match", "allow.sshd_options"),
        ("sshd_options", "logingracetime", "allow.sshd_options"),
        ("sshd_options", "LoginGraceTime 0", "allow.sshd_options"),
        ("sshd_options", "", "allow.sshd_options"),
        ("sysctl_keys", "kernel.core_pattern", "allow.sysctl_keys"),
        (
            "sysctl_keys",
            "user.max_user_namespaces",
            "allow.sysctl_keys",
        ),
        ("sysctl_keys", "kernel/kptr_restrict", "allow.sysctl_keys"),
        ("sysctl_keys", "kernel.kptr_restrict=2", "allow.sysctl_keys"),
        ("modules_block", "squashfs", "allow.modules_block"),
        ("modules_block", "n-hdlc", "allow.modules_block"),
        ("modules_block", "DCCP", "allow.modules_block"),
    ];
    for &(key, name, field) in cases {
        let e = allow_of(&format!("{key} = {}", array(&[name]))).unwrap_err();
        assert_eq!(e, Error::at("not_in_fixed_table", field), "{key} {name:?}");
        // One bad name refuses the whole list.
        let e = allow_of(&format!(
            "{key} = {}",
            array(&[name, "dccp", "LoginGraceTime", "fs.suid_dumpable"])
        ))
        .unwrap_err();
        assert_eq!(e.field, Some(field));
    }
}

#[test]
fn values_cannot_be_configured() {
    // Only names: a table of values, or a value in place of a name, is
    // not a configuration.
    assert_eq!(
        allow_of("sshd_options = { LoginGraceTime = \"0\" }")
            .unwrap_err()
            .code,
        "bad_toml"
    );
    assert_eq!(
        allow_of("sysctl_keys = [[\"kernel.kptr_restrict\", \"2\"]]")
            .unwrap_err()
            .code,
        "bad_toml"
    );
    assert_eq!(allow_of("sysctl_keys = [2]").unwrap_err().code, "bad_toml");
}

#[test]
fn duplicates_are_refused() {
    let e = allow_of("modules_block = [\"dccp\", \"dccp\"]").unwrap_err();
    assert_eq!(e, Error::at("duplicate_entry", "allow.modules_block"));
    let e = allow_of("sshd_options = [\"MaxAuthTries\", \"MaxAuthTries\"]").unwrap_err();
    assert_eq!(e, Error::at("duplicate_entry", "allow.sshd_options"));
}

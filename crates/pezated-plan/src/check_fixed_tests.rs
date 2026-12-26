// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The planner's check of the fixed operations of Level-A: allowed only when
//! both in the fixed table and in the operator's list.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use pezate_plan_model::{ModuleBlockStep, SshdOptionStep, SysctlStep};

const CVE: &str = "CVE-2024-6387";

fn advisories() -> Vec<AdvisoryFact> {
    vec![AdvisoryFact {
        package: "openssh-server".into(),
        installed: "1:9.6p1-3ubuntu13".into(),
        fixed: "1:9.6p1-3ubuntu13.3".into(),
        kev: false,
        cves: vec![CVE.into()],
        cves_omitted: 0,
        fixed_by: CVE.into(),
        fixed_is_source: None,
        apt_newest: crate::apt_lists::AptNewest::Unknown,
        apt_listed: Vec::new(),
    }]
}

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

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

#[test]
fn allowed_when_in_the_table_and_the_list() {
    let sshd_list = strings(&["LoginGraceTime"]);
    let sysctl_list = strings(&["kernel.unprivileged_bpf_disabled"]);
    let module_list = strings(&["dccp"]);
    let allow = FixedAllow {
        sshd_options: &sshd_list,
        sysctl_keys: &sysctl_list,
        modules_block: &module_list,
        sysctl_current: &[],
    };
    let adv = advisories();
    let ok = |s: &Step| fixed_allowed(s, &allow, &adv);
    assert_eq!(ok(&sshd("LoginGraceTime", "0")), Ok(()));
    assert_eq!(ok(&sysctl("kernel.unprivileged_bpf_disabled", "2")), Ok(()));
    assert_eq!(ok(&module("dccp")), Ok(()));
    // In the table, not in the list.
    assert_eq!(
        ok(&sshd("MaxAuthTries", "3")),
        Err("sshd_option_not_allowed")
    );
    assert_eq!(
        ok(&sysctl("fs.suid_dumpable", "0")),
        Err("sysctl_key_not_allowed")
    );
    assert_eq!(ok(&module("rds")), Err("module_not_allowed"));
    // Not in the table, whatever the list says.
    let bad_list = strings(&["ForceCommand"]);
    let wide = FixedAllow {
        sshd_options: &bad_list,
        ..allow.clone()
    };
    assert_eq!(
        fixed_allowed(&sshd("ForceCommand", "x"), &wide, &adv),
        Err("fixed_key_not_in_table")
    );
    // A value outside the table.
    assert_eq!(
        ok(&sshd("LoginGraceTime", "0\nForceCommand x")),
        Err("bad_fixed_value")
    );
    assert_eq!(
        ok(&sysctl("kernel.unprivileged_bpf_disabled", "1")),
        Err("fixed_value_not_allowed")
    );
    // A CVE the advisories do not hold.
    let other = Step::Sysctl(SysctlStep {
        key: "kernel.unprivileged_bpf_disabled".into(),
        value: "2".into(),
        cves: vec!["CVE-2026-99999".into()],
    });
    assert_eq!(ok(&other), Err("unknown_cve"));
}

#[test]
fn empty_lists_refuse_everything() {
    let allow = FixedAllow::default();
    let adv = advisories();
    for s in [
        sshd("LoginGraceTime", "0"),
        sysctl("kernel.unprivileged_bpf_disabled", "2"),
        module("dccp"),
    ] {
        assert!(fixed_allowed(&s, &allow, &adv).is_err(), "{s:?}");
    }
}

#[test]
fn a_kernel_parameter_must_be_stricter_than_now() {
    let list = strings(&["kernel.unprivileged_bpf_disabled", "fs.suid_dumpable"]);
    let current = vec![
        (
            "kernel.unprivileged_bpf_disabled".to_string(),
            "2".to_string(),
        ),
        ("fs.suid_dumpable".to_string(), "7".to_string()),
    ];
    let allow = FixedAllow {
        sysctl_keys: &list,
        sysctl_current: &current,
        ..FixedAllow::default()
    };
    let adv = advisories();
    assert_eq!(
        fixed_allowed(
            &sysctl("kernel.unprivileged_bpf_disabled", "2"),
            &allow,
            &adv
        ),
        Err("not_stricter")
    );
    assert_eq!(
        fixed_allowed(&sysctl("fs.suid_dumpable", "0"), &allow, &adv),
        Err("sysctl_current_unknown")
    );
    let weaker = vec![(
        "kernel.unprivileged_bpf_disabled".to_string(),
        "0".to_string(),
    )];
    let allow = FixedAllow {
        sysctl_current: &weaker,
        ..allow
    };
    assert_eq!(
        fixed_allowed(
            &sysctl("kernel.unprivileged_bpf_disabled", "2"),
            &allow,
            &adv
        ),
        Ok(())
    );
}

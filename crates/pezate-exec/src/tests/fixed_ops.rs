// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed operations of Level-A are refused at V1 until their root
//! helper exists: nothing is stored, and no snapshot is ever taken.

use super::*;
use pezate_plan_model::{ModuleBlockStep, SshdOptionStep, SysctlStep};

fn cves() -> Vec<String> {
    vec!["CVE-2024-6387".into()]
}

fn reload_ssh() -> Step {
    Step::Unit(UnitStep {
        action: UnitAction::Reload,
        name: "ssh.service".into(),
    })
}

fn ssh_active() -> Step {
    Step::Check(CheckStep {
        kind: CheckKind::UnitActive,
        name: Some("ssh.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    })
}

#[test]
fn fixed_operations_are_refused_at_v1() {
    let k = Key::new(1);
    let cases = [
        vec![
            Step::SshdOption(SshdOptionStep {
                key: "LoginGraceTime".into(),
                value: "0".into(),
                cves: cves(),
            }),
            reload_ssh(),
            ssh_active(),
        ],
        vec![Step::Sysctl(SysctlStep {
            key: "kernel.unprivileged_bpf_disabled".into(),
            value: "2".into(),
            cves: cves(),
        })],
        vec![Step::ModuleBlock(ModuleBlockStep {
            module: "dccp".into(),
            cves: cves(),
        })],
    ];
    for steps in cases {
        let mut x = exec(SecondSigner::Same, &[&k]);
        let bytes = procedure("pp-1", steps);
        // The shape is valid: only the executor refuses it.
        let p = plan::parse(&bytes).unwrap();
        plan::validate(
            &p,
            &plan::Context {
                format: pezate_pkgver::Format::Deb,
            },
        )
        .unwrap();
        assert_eq!(
            x.submit(&bytes).unwrap_err(),
            no(FIXED_OP_NOT_YET_EXECUTABLE)
        );
        assert_eq!(x.state("pp-1"), None);
        assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    }
}

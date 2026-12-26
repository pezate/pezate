// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The fixed operations of Level-A always carry a machine mark, so they always
//! go to the second stage, whatever the auditor says.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use pezate_plan_model::{ModuleBlockStep, SshdOptionStep, SysctlStep, SCHEMA};

fn proc_of(steps: Vec<Step>) -> Procedure {
    Procedure {
        schema: SCHEMA.into(),
        plan_id: "pp-1".into(),
        host_id: "0123456789abcdef0123456789abcdef".into(),
        created_at: "2026-11-24T03:00:00Z".into(),
        expires_at: "2026-11-25T03:00:00Z".into(),
        inventory_hash: format!("sha256:{}", "a".repeat(64)),
        steps,
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    }
}

fn cves() -> Vec<String> {
    vec!["CVE-2024-6387".into()]
}

#[test]
fn fixed_operations_are_always_marked() {
    let p = proc_of(vec![
        Step::Snapshot {},
        Step::SshdOption(SshdOptionStep {
            key: "LoginGraceTime".into(),
            value: "0".into(),
            cves: cves(),
        }),
        Step::Sysctl(SysctlStep {
            key: "kernel.unprivileged_bpf_disabled".into(),
            value: "2".into(),
            cves: cves(),
        }),
        Step::ModuleBlock(ModuleBlockStep {
            module: "dccp".into(),
            cves: cves(),
        }),
    ]);
    let m = machine_marks(&p, None);
    let at = |step: usize, reason: Reason| m.contains(&Mark { step, reason });
    assert!(at(1, Reason::SshdOption));
    assert!(at(1, Reason::RemoteAccess));
    assert!(at(2, Reason::KernelParameter));
    assert!(at(3, Reason::ModuleBlock));
    // No auditor marks: the machine marks alone send them to stage 2.
    let marks = Marks::new(&p, &[], None);
    assert_eq!(marks.second_stage(), [1, 2, 3]);
    assert!(marks.auditor_only.is_empty());
}

#[test]
fn reasons_have_stable_codes() {
    for (r, code) in [
        (Reason::SshdOption, "\"sshd_option\""),
        (Reason::KernelParameter, "\"kernel_parameter\""),
        (Reason::ModuleBlock, "\"module_block\""),
    ] {
        assert_eq!(serde_json::to_string(&r).unwrap(), code);
    }
}

fn upgrade(name: &str) -> Step {
    Step::Package(PackageStep {
        action: pezate_plan_model::PackageAction::Upgrade,
        name: name.into(),
        from: "1.0".into(),
        to: Some("1.1".into()),
        cves: cves(),
    })
}

fn change_of(name: &str, kind: OriginKind, files: FilesKind) -> Change {
    let found = matches!(kind, OriginKind::Archive | OriginKind::OtherRepository);
    Change {
        name: name.into(),
        arch: "amd64".into(),
        from: Some("1.0".into()),
        to: Some("1.1".into()),
        origin: Some(crate::origin::Origin {
            kind,
            installed_in: if found {
                vec!["x_dists_y_".into()]
            } else {
                vec![]
            },
            target_in: vec!["x_dists_y-security_".into()],
        }),
        files: Some(crate::origin::FilesCheck {
            kind: files,
            changed: u32::from(files == FilesKind::Changed),
            missing: 0,
            unreadable: 0,
            walked: 0,
            first: vec![],
            conffiles: 0,
            conffiles_first: vec![],
            conffiles_unread: 0,
            conffiles_unreadable: false,
        }),
    }
}

/// A host that is behind on updates: every installed version left the
/// lists. No step is marked, so the plain approval is enough.
#[test]
fn versions_only_in_the_dpkg_status_are_not_marked() {
    let names: Vec<String> = (0..61).map(|i| format!("libpkg{i}")).collect();
    let mut steps = vec![Step::Snapshot {}];
    steps.extend(names.iter().map(|n| upgrade(n)));
    let p = proc_of(steps);
    let mut res = Resolution {
        changes: names
            .iter()
            .map(|n| change_of(n, OriginKind::NotInRepository, FilesKind::Unchanged))
            .collect(),
        pins_by_pattern: false,
    };
    assert!(res.changes.iter().all(dpkg_only));
    assert!(res.changes.iter().all(|c| fact_marks(c).is_empty()));
    assert!(!has_custom_change(&res));
    assert!(machine_marks(&p, Some(&res)).is_empty());
    assert!(!Marks::new(&p, &[], Some(&res)).needs_second());

    // One package from a source that is not official among them: only
    // its own step is marked.
    res.changes[7] = change_of("libpkg7", OriginKind::OtherRepository, FilesKind::Unchanged);
    assert!(has_custom_change(&res));
    let at = change_step(&p, &res.changes[7]).unwrap();
    assert_eq!(
        machine_marks(&p, Some(&res)),
        vec![Mark {
            step: at,
            reason: Reason::CustomPackage
        }]
    );
    let marks = Marks::new(&p, &[], Some(&res));
    assert_eq!(marks.second_stage(), vec![at]);
    assert!(marks.needs_second());
}

/// What stays a mark and what does not, for every measured kind.
#[test]
fn the_marks_of_each_measured_kind() {
    use FilesKind as F;
    use OriginKind as K;
    let custom = [Reason::CustomPackage];
    let files = [Reason::PackageFilesChanged];
    let both = [Reason::CustomPackage, Reason::PackageFilesChanged];
    let cases: &[(K, F, &[Reason])] = &[
        (K::Archive, F::Unchanged, &[]),
        (K::SeenBefore, F::Unchanged, &[]),
        (K::NotInRepository, F::Unchanged, &[]),
        (K::OtherRepository, F::Unchanged, &custom),
        (K::Unknown, F::Unchanged, &custom),
        (K::Archive, F::Changed, &files),
        (K::Archive, F::Unknown, &files),
        (K::SeenBefore, F::Changed, &files),
        (K::NotInRepository, F::Changed, &files),
        (K::NotInRepository, F::Unknown, &files),
        (K::OtherRepository, F::Changed, &both),
        (K::Unknown, F::Changed, &both),
    ];
    for (k, f, want) in cases {
        let c = change_of("libfoo1", *k, *f);
        assert_eq!(fact_marks(&c), want.to_vec(), "{k:?} {f:?}");
        assert_eq!(dpkg_only(&c), *k == K::NotInRepository, "{k:?} {f:?}");
    }
    // A new package carries no facts and is never counted.
    let mut new = change_of("libfoo1", K::NotInRepository, F::Unchanged);
    new.from = None;
    assert!(fact_marks(&new).is_empty());
    assert!(!dpkg_only(&new));
}

/// The marks come from the measured facts: two procedures that differ
/// only in what the planner wrote (the CVEs and the explanation) get the
/// same marks from the same resolution.
#[test]
fn plan_text_does_not_change_the_fact_marks() {
    let res = Resolution {
        changes: vec![
            change_of("liba1", OriginKind::NotInRepository, FilesKind::Unchanged),
            change_of("libb1", OriginKind::OtherRepository, FilesKind::Unchanged),
            change_of("libc1", OriginKind::Unknown, FilesKind::Changed),
        ],
        pins_by_pattern: false,
    };
    let a = proc_of(vec![
        Step::Snapshot {},
        upgrade("liba1"),
        upgrade("libb1"),
        upgrade("libc1"),
    ]);
    let mut b = a.clone();
    for s in &mut b.steps {
        if let Step::Package(p) = s {
            p.cves = vec!["CVE-2020-0001".into(), "CVE-2020-0002".into()];
        }
    }
    b.explain = Some("the words of the planner".into());
    b.fixed_unverified = vec![1];
    assert_ne!(a, b);
    let want = vec![
        Mark {
            step: 2,
            reason: Reason::CustomPackage,
        },
        Mark {
            step: 3,
            reason: Reason::CustomPackage,
        },
        Mark {
            step: 3,
            reason: Reason::PackageFilesChanged,
        },
    ];
    assert_eq!(machine_marks(&a, Some(&res)), want);
    assert_eq!(machine_marks(&b, Some(&res)), want);
}

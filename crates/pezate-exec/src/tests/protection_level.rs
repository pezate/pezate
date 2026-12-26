// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `[host] protection_level` in the executor: pezate applies only on
//! hosts declared PL0 or PL1. Any other declaration (PL2, PL3, none, or a
//! value that is not a level) is refused at V1 and again at V2 before the
//! snapshot, with `protection_level_not_preview`, and `status` warns.

use super::*;

fn with_level(d: Declaration, k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.protection_level = d;
    x
}

/// Every declaration that does not apply.
fn refused_levels() -> [Declaration; 4] {
    [
        Declaration::Declared(ProtectionLevel::Pl2),
        Declaration::Declared(ProtectionLevel::Pl3),
        Declaration::NotDeclared,
        Declaration::Invalid,
    ]
}

const W: &str = pezate_ipc::warning::PROTECTION_LEVEL_NOT_PREVIEW;

#[test]
fn pl0_and_pl1_apply_as_before() {
    let k = Key::new(1);
    for l in [ProtectionLevel::Pl0, ProtectionLevel::Pl1] {
        let mut x = with_level(Declaration::Declared(l), &k);
        assert!(!x.warnings().contains(&W), "{l:?}");
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        let shown = x.show("pp-1").unwrap();
        assert_eq!(shown.protection_level.as_deref(), Some(l.as_str()));
        approve1(&mut x, "pp-1", &k).unwrap();
        assert_eq!(run_done(&mut x).state, State::Done, "{l:?}");
    }
}

#[test]
fn other_levels_are_refused_at_v1() {
    let k = Key::new(1);
    for d in refused_levels() {
        let mut x = with_level(d, &k);
        assert!(x.warnings().contains(&W), "{d:?}");
        let r = submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap_err();
        assert_eq!(r.code, PROTECTION_LEVEL_NOT_PREVIEW, "{d:?}");
        assert!(x.plans.is_empty());
        assert!(x.host.log.is_empty(), "{d:?}: nothing asked of the host");
    }
}

/// A procedure accepted and approved while the host was declared PL1 is
/// refused before the snapshot once the executor runs with another
/// declaration (it is read again at every start).
#[test]
fn other_levels_are_refused_at_v2_before_the_snapshot() {
    let k = Key::new(1);
    for d in refused_levels() {
        let mut x = with_level(Declaration::Declared(ProtectionLevel::Pl1), &k);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
        x.cfg.protection_level = d;
        let log = x.host.log.clone();
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::Invalid, Some(PROTECTION_LEVEL_NOT_PREVIEW)),
            "{d:?}"
        );
        assert_eq!(x.host.log, log, "{d:?}: no snapshot, nothing applied");
        assert!(x.warnings().contains(&W));
    }
}

/// V2 reads the declaration of the file on disk too: one that does not
/// apply refuses even when the hash matches.
#[test]
fn v2_reads_the_declaration_on_disk() {
    let k = Key::new(1);
    for d in refused_levels() {
        let mut x = with_level(Declaration::Declared(ProtectionLevel::Pl0), &k);
        // The same file as at start: only the declaration decides.
        let loaded = pezate_plan_model::config_hash::sha256(b"[host]\n");
        x.set_config_sha256(Some(loaded.clone()));
        let lists = AllowLists {
            file_allow: x.cfg.file_allow.clone(),
            unit_allow: x.cfg.unit_allow.clone(),
            package_allow: x.cfg.package_allow.clone(),
            packages_all_security: x.cfg.packages_all_security,
            healthcheck_allow: x.cfg.healthcheck_allow.clone(),
        };
        x.set_config_reread(Box::new(move || {
            Ok(ConfigOnDisk {
                allow: lists.clone(),
                config_sha256: loaded.clone(),
                protection_level: d,
            })
        }));
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        let log = x.host.log.clone();
        let out = x.run_next().unwrap();
        assert_eq!(out.reason, Some(PROTECTION_LEVEL_NOT_PREVIEW), "{d:?}");
        assert_eq!(x.host.log, log);
    }
}

/// A declaration rewritten after approval (here PL1 to PL3, the executor
/// not restarted) is stopped by the start-time configuration hash:
/// `executor_config_stale` before step 0.
#[test]
fn a_declaration_rewritten_after_approval_is_stale() {
    let k = Key::new(1);
    let mut x = with_level(Declaration::Declared(ProtectionLevel::Pl1), &k);
    let loaded = pezate_plan_model::config_hash::sha256(b"[host]\nprotection_level = \"PL1\"\n");
    let now = pezate_plan_model::config_hash::sha256(b"[host]\nprotection_level = \"PL3\"\n");
    x.set_config_sha256(Some(loaded));
    let lists = AllowLists {
        file_allow: x.cfg.file_allow.clone(),
        unit_allow: x.cfg.unit_allow.clone(),
        package_allow: x.cfg.package_allow.clone(),
        packages_all_security: x.cfg.packages_all_security,
        healthcheck_allow: x.cfg.healthcheck_allow.clone(),
    };
    x.set_config_reread(Box::new(move || {
        Ok(ConfigOnDisk {
            allow: lists.clone(),
            config_sha256: now.clone(),
            protection_level: Declaration::Declared(ProtectionLevel::Pl3),
        })
    }));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let log = x.host.log.clone();
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(EXECUTOR_CONFIG_STALE))
    );
    assert_eq!(x.host.log, log);
}

#[test]
fn show_gives_the_fixed_code() {
    let k = Key::new(1);
    let mut x = with_level(Declaration::Declared(ProtectionLevel::Pl1), &k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    for d in refused_levels() {
        x.cfg.protection_level = d;
        let shown = x.show("pp-1").unwrap();
        assert_eq!(shown.protection_level.as_deref(), Some(d.code()));
        assert!(pezate_plan_model::protection_level::CODES.contains(&d.code()));
    }
}

/// A signature in the rollback namespace.
fn rb_sign(k: &Key, msg: &[u8]) -> Vec<u8> {
    k.0.sign(pezate_approval::ROLLBACK_NAMESPACE, HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

/// pp-1 (restart nginx, check it) applied on a PL1 host and waiting for
/// its second check.
fn verifying_at_pl1(k: &Key) -> Executor<Fake> {
    let mut x = with_level(Declaration::Declared(ProtectionLevel::Pl1), k);
    submit(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), unit_active()]),
    )
    .unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    x
}

/// Rollback has no level check: on a host now treated as Protect-2 (declared
/// PL2, or not declared), a failed second check still rolls back, and a
/// person can still roll back by hand.
#[test]
fn rollback_still_works_on_a_host_not_declared_pl0_or_pl1() {
    let k = Key::new(1);
    for d in [
        Declaration::Declared(ProtectionLevel::Pl2),
        Declaration::NotDeclared,
    ] {
        // The automatic rollback after a failed second check.
        let mut x = verifying_at_pl1(&k);
        x.cfg.protection_level = d;
        x.host.rollback_result = Some(Rollback::Done);
        x.host.check_code = Some("unit_not_active");
        advance(&mut x, SECOND_CHECK);
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::RolledBack, Some(SECOND_CHECK_FAILED)),
            "{d:?}"
        );
        assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");

        // The manual rollback a person signs.
        let mut x = verifying_at_pl1(&k);
        x.cfg.protection_level = d;
        x.host.rollback_result = Some(Rollback::Done);
        let shown = x.show_rollback("pp-1").unwrap();
        x.rollback_manual("pp-1", false, &rb_sign(&k, shown.record.as_bytes()))
            .unwrap();
        assert_eq!(x.state("pp-1"), Some(State::RolledBack), "{d:?}");
        assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
    }
}

/// The protective settings the daemon records: absent at first, kept
/// across a save and restore, and kept as before when the save fails.
#[test]
fn the_config_baseline_is_saved_and_restored() {
    let k = Key::new(1);
    let mut x = with_level(Declaration::Declared(ProtectionLevel::Pl1), &k);
    assert_eq!(x.config_baseline(), None);
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap_or_default();
    assert!(v.get("config_baseline").is_none());
    let b: BTreeMap<String, String> = [("host.protection_level".to_string(), "PL1".to_string())]
        .into_iter()
        .collect();
    x.set_config_baseline(b.clone()).unwrap();
    assert_eq!(x.config_baseline(), Some(&b));
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.config_baseline(), Some(&b));
    // A failed save keeps the record before.
    let mut c = y;
    c.host.crash_after_persists = Some(0);
    let other: BTreeMap<String, String> =
        [("host.protection_level".to_string(), "PL0".to_string())]
            .into_iter()
            .collect();
    assert!(c.set_config_baseline(other).is_err());
    assert_eq!(c.config_baseline(), Some(&b));
}

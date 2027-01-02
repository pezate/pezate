// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The CLI's checks against answers from a real executor (with a fake host),
//! then against tampered answers.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use crate::{check, sign};
use pezate_exec::{
    Change, Config, Executor, FileInfo, Host, HostError, Packages, Resolution, Rollback,
    SecondSigner,
};
use pezate_ipc::{AuditMark, AuditOutcome, AuditResult, MarkKind, NotReviewedReason};
use pezate_plan_model::{
    self as plan, CheckStep, PackageAction, PackageStep, Procedure, Step, UnitAction, UnitStep,
};
use ssh_key::{private::Ed25519Keypair, LineEnding, PrivateKey};

const HOST: &str = "0123456789abcdef0123456789abcdef";
const INV: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DEB: pezate_pkgver::Format = pezate_pkgver::Format::Deb;

/// The id counter, and whether the transaction was applied (openssl is
/// then at 1.0-2).
struct Fake(u32, bool);

impl Host for Fake {
    fn file_writable(&self, _path: &str) -> Result<bool, HostError> {
        Ok(true)
    }
    fn file_selinux_labelled(&self, _path: &str) -> Result<bool, HostError> {
        Ok(false)
    }
    fn root_subvolume(&self) -> Result<pezate_exec::RootSubvolume, HostError> {
        pezate_exec::RootSubvolume::new(256, "/@").ok_or(HostError { code: "bad_fake" })
    }
    fn btrfs_present(&self) -> bool {
        true
    }
    fn boot_config(&self) -> Result<(), pezate_exec::BootFinding> {
        Ok(())
    }
    fn package_boot_class(
        &self,
        _name: &str,
        _arch: Option<&str>,
    ) -> Result<Option<&'static str>, HostError> {
        Ok(None)
    }
    fn now(&self) -> String {
        "2026-11-21T04:00:00Z".into()
    }
    fn random_id(&mut self) -> Result<String, HostError> {
        self.0 += 1;
        Ok(format!("{:032x}", self.0))
    }
    fn packages(&self) -> Result<Packages, HostError> {
        Ok(Packages {
            inventory_hash: INV.into(),
            installed: [(
                "openssl".to_string(),
                if self.1 { "1.0-2" } else { "1.0-1" }.to_string(),
            )]
            .into(),
            ambiguous: vec![],
            held: vec![],
            partway: Default::default(),
        })
    }
    fn resolve(&self, ups: &[(String, String)]) -> Result<Resolution, HostError> {
        Ok(Resolution {
            changes: ups
                .iter()
                .map(|(n, t)| Change {
                    name: n.clone(),
                    arch: "amd64".into(),
                    from: Some("1.0-1".into()),
                    to: Some(t.clone()),
                    origin: None,
                    files: None,
                })
                .collect(),
            pins_by_pattern: false,
        })
    }
    fn snapshot(&mut self) -> Result<String, HostError> {
        Ok("s".into())
    }
    fn apply(&mut self, _: &Resolution) -> Result<(), HostError> {
        self.1 = true;
        Ok(())
    }
    fn package_manager_busy(&mut self) -> Result<bool, HostError> {
        Ok(false)
    }
    fn dpkg_interrupted(&self) -> Result<u32, HostError> {
        Ok(0)
    }
    fn hold(&mut self, _: &str, _: bool) -> Result<(), HostError> {
        Ok(())
    }
    fn unit(&mut self, _: UnitAction, _: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn file_info(&self, _: &str) -> Result<FileInfo, HostError> {
        Ok(FileInfo {
            exists: false,
            executable: false,
            in_snapshot: true,
            other_xattr: false,
        })
    }
    fn write_file(&mut self, _: &str, _: Option<&str>, _: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn check(&mut self, _: &CheckStep) -> Result<(), HostError> {
        Ok(())
    }
    fn same_subvolume_as_root(&self, path: &str) -> pezate_exec::Placement {
        if path == "/var" {
            pezate_exec::Placement::InsideRoot
        } else if path == "/root" {
            pezate_exec::Placement::Unknown(pezate_exec::SANDBOX_HIDDEN)
        } else {
            pezate_exec::Placement::Separate
        }
    }
    fn boot_id(&self) -> Result<String, HostError> {
        Ok("boot-1".into())
    }
    fn rollback_target(&mut self) -> Option<String> {
        None
    }
    fn snapshot_position(&mut self) -> Result<pezate_exec::SnapshotPosition, HostError> {
        Ok(pezate_exec::SnapshotPosition::default())
    }
    fn package_units(&self, _: &str, _: Option<&str>) -> Result<Vec<String>, HostError> {
        Ok(vec![])
    }
    fn unit_status(&mut self, _: &str) -> Result<pezate_exec::UnitStatus, HostError> {
        Ok(pezate_exec::UnitStatus {
            state: pezate_exec::UnitState::Active,
            failed: false,
            oneshot: false,
            success: true,
            main_start: 1,
        })
    }
    fn ephemeral_port_range(&self) -> (u16, u16) {
        pezate_exec::DEFAULT_EPHEMERAL_PORTS
    }
    fn sleep(&mut self, _: u64) {}
    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
        Ok(vec![])
    }
    fn failed_units(&mut self) -> Result<u32, HostError> {
        Ok(0)
    }
    fn healthcheck_definitions(&mut self, profiles: &[String]) -> pezate_exec::Definitions {
        pezate_exec::Definitions {
            settings: Ok("sha256:settings".into()),
            profiles: profiles
                .iter()
                .map(|p| (p.clone(), Ok(format!("sha256:{p}"))))
                .collect(),
        }
    }
    fn rollback(&mut self, _: &str) -> Result<Rollback, HostError> {
        Ok(Rollback::Done)
    }
    fn check_snapshot(&mut self, _: &str, _: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn persist(&mut self, _: &[u8]) -> Result<(), HostError> {
        Ok(())
    }
}

pub(crate) fn key() -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[3; 32]))
}

fn executor() -> Executor<Fake> {
    executor_with(pezate_exec::RestoreBackend::Snapper)
}

fn executor_with(restore_backend: pezate_exec::RestoreBackend) -> Executor<Fake> {
    executor_at(
        restore_backend,
        pezate_exec::Declaration::Declared(pezate_exec::ProtectionLevel::Pl1),
    )
}

/// [`executor_with`] on a host declared `level`.
fn executor_at(
    restore_backend: pezate_exec::RestoreBackend,
    level: pezate_exec::Declaration,
) -> Executor<Fake> {
    let signer =
        pezate_approval::Signer::parse("a.pub", &key().public_key().to_openssh().unwrap()).unwrap();
    Executor::new(
        Config {
            host_id: HOST.into(),
            format: DEB,
            signers: vec![signer],
            second_signer: SecondSigner::Same,
            max_pending: 8,
            file_allow: vec!["/etc/nginx".into()],
            unit_allow: vec!["nginx.service".into(), "ssh.service".into()],
            package_allow: vec!["openssl".into()],
            packages_all_security: false,
            healthcheck_allow: vec![],
            rollback_mode: pezate_exec::RollbackMode::Auto,
            second_check_after: 300,
            defaults: pezate_exec::DefaultChecks::default(),
            restore_backend,
            protection_level: level,
            custom_packages: pezate_exec::CustomPackages::Mark,
        },
        Fake(0, false),
    )
    .unwrap()
}

fn procedure() -> Vec<u8> {
    procedure_marked(false)
}

/// [`procedure`], with `notices_incomplete` set to `marked`.
fn procedure_marked(marked: bool) -> Vec<u8> {
    procedure_edited(|p| p.notices_incomplete = marked)
}

/// [`procedure`], changed by `edit` before it is made canonical.
fn procedure_edited(edit: impl FnOnce(&mut Procedure)) -> Vec<u8> {
    let mut p = Procedure {
        schema: plan::SCHEMA.into(),
        plan_id: "pp-1".into(),
        host_id: HOST.into(),
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: INV.into(),
        steps: vec![
            Step::Snapshot {},
            Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: "openssl".into(),
                from: "1.0-1".into(),
                to: Some("1.0-2".into()),
                cves: vec![],
            }),
            Step::Unit(UnitStep {
                action: UnitAction::Restart,
                name: "ssh.service".into(),
            }),
        ],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    edit(&mut p);
    plan::canonical(&p).unwrap()
}

fn audit(
    outcome: AuditOutcome,
    reason: Option<NotReviewedReason>,
    marks: Vec<AuditMark>,
) -> AuditResult {
    AuditResult {
        outcome,
        reason,
        marks,
        request_sha256: None,
        answer_sha256: None,
    }
}

/// pp-1 shown after the auditor's result `r`.
fn shown_with(r: &AuditResult) -> (Executor<Fake>, pezate_exec::Shown) {
    let mut x = executor();
    let b = procedure();
    x.submit(&b).unwrap();
    x.audit_result("pp-1", &plan::hash_bytes(&b), r).unwrap();
    let s = x.show("pp-1").unwrap();
    (x, s)
}

fn shown() -> (Executor<Fake>, pezate_exec::Shown) {
    shown_of(procedure())
}

/// The executor's answer to `show` for the procedure `b`.
fn shown_of(b: Vec<u8>) -> (Executor<Fake>, pezate_exec::Shown) {
    let mut x = executor();
    x.submit(&b).unwrap();
    x.audit_result(
        "pp-1",
        &plan::hash_bytes(&b),
        &audit(AuditOutcome::NoLevelBSteps, None, vec![]),
    )
    .unwrap();
    let s = x.show("pp-1").unwrap();
    (x, s)
}

#[test]
fn a_true_answer_passes() {
    let (_, s) = shown();
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.marks.second_stage(), vec![2]);
    assert_eq!(c.plan_hash, s.plan_hash);
}

#[test]
fn tampered_answers_are_refused() {
    let (_, s) = shown();
    type Tamper = fn(&mut pezate_exec::Shown);
    let cases: [(Tamper, &str); 6] = [
        (
            |s| s.plan_hash = format!("sha256:{}", "b".repeat(64)),
            "plan_hash_differs",
        ),
        (
            |s| s.txn_hash = Some(format!("sha256:{}", "b".repeat(64))),
            "txn_hash_differs",
        ),
        // A resolution that pulls in something else, with its hash fixed up.
        (
            |s| {
                let res = s.resolution.as_mut().unwrap();
                res.changes[0].to = Some("9.9-9".into());
                s.txn_hash = Some(pezate_exec::txn_hash(res).unwrap());
            },
            "record_differs",
        ),
        // The executor hides the machine mark on the ssh restart.
        (|s| s.marks.machine.clear(), "marks_differ"),
        // A record that skips the second stage.
        (
            |s| {
                let mut r = pezate_approval::record::parse_stage1(s.record.as_bytes()).unwrap();
                r.second_stage.clear();
                s.record =
                    String::from_utf8(pezate_approval::record::to_bytes(&r).unwrap()).unwrap();
            },
            "record_differs",
        ),
        (|s| s.resolution = None, "resolution_missing_or_unexpected"),
    ];
    for (tamper, code) in cases {
        let mut t = s.clone();
        tamper(&mut t);
        assert_eq!(check::stage1(&t).unwrap_err().code, code);
    }
}

#[test]
fn measured_paths_reach_the_screen() {
    let mut x = executor();
    x.check_placement("/var/lib/pezate-exec", "/var/log/pezate-exec");
    let b = procedure();
    x.submit(&b).unwrap();
    x.audit_result(
        "pp-1",
        &plan::hash_bytes(&b),
        &audit(AuditOutcome::NoLevelBSteps, None, vec![]),
    )
    .unwrap();
    let s = x.show("pp-1").unwrap();
    let measured = s.clone();
    let c = check::stage1(&s).unwrap();
    let paths = c.outside_snapshot.clone().unwrap();
    // The fake puts /var in the root subvolume, the rest apart.
    assert!(!paths.contains(&"/var".to_string()));
    for p in [
        "/home",
        "/var/lib/pezate-exec",
        "/var/log",
        "/var/log/pezate-exec",
    ] {
        assert!(paths.contains(&p.to_string()), "{p}");
    }
    let screen = crate::screen::stage1(
        &c.proc,
        c.resolution.as_ref(),
        &c.marks,
        c.outside_snapshot.as_deref(),
        &c.outside_unchecked,
        &c.outside_sandbox_hidden,
        &|_| None,
    );
    let h = pezate_render::heading::OUTSIDE_SNAPSHOT;
    assert!(screen.contains(&format!("  {h}:\n    /home\n")), "{screen}");
    assert!(screen.contains("    /var/lib/pezate-exec\n"));
    assert!(!screen.contains(pezate_render::heading::OUTSIDE_SNAPSHOT_UNKNOWN));
    // The fake's sandbox hides /root: not measured as outside, but shown
    // right after the list as hidden by the sandbox, likely outside.
    assert!(!paths.contains(&"/root".to_string()));
    assert_eq!(c.outside_sandbox_hidden, ["/root"]);
    assert!(c.outside_unchecked.is_empty());
    let u = pezate_render::heading::OUTSIDE_SANDBOX_HIDDEN;
    assert!(
        screen.contains(&format!(
            "    /var/tmp\n  {u}:\n    /root\n{}:\n",
            pezate_render::heading::STEPS
        )),
        "{screen}"
    );
    // Not measured: the old line, and nothing unchecked.
    let (_, s) = shown();
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.outside_snapshot, None);
    assert!(c.outside_unchecked.is_empty());
    assert!(c.outside_sandbox_hidden.is_empty());
    // Unchecked places only with a measurement, never also measured
    // outside, and in the same shape and bound as measured ones.
    let mut t = s.clone();
    t.outside_unchecked = vec!["/root".into()];
    assert_eq!(check::stage1(&t).unwrap_err().code, "bad_outside_unchecked");
    let mut t = measured.clone();
    t.outside_unchecked = vec!["/home".into()];
    assert_eq!(check::stage1(&t).unwrap_err().code, "bad_outside_unchecked");
    // Not a place the executor measures, unsorted, twice, too many.
    let bad: [&[&str]; 8] = [
        &["root"],
        &["/a/../b"],
        &["/a b"],
        &["/a\u{1b}"],
        &["/etc"],
        &["/root/x"],
        &["/srv", "/root"],
        &["/root", "/root"],
    ];
    for b in bad {
        let mut t = measured.clone();
        t.outside_unchecked = b.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            check::stage1(&t).unwrap_err().code,
            "bad_outside_unchecked",
            "{b:?}"
        );
    }
    let mut t = measured.clone();
    t.outside_unchecked = vec!["/root".to_string(); check::MAX_OUTSIDE_PATHS + 1];
    assert_eq!(check::stage1(&t).unwrap_err().code, "bad_outside_unchecked");
    // Sorted, once each, all candidates: accepted (here as from an older
    // executor, which listed the places its sandbox hides as not checked).
    let mut t = measured.clone();
    t.outside_sandbox_hidden.clear();
    t.outside_unchecked = vec!["/root".into(), "/srv".into()];
    t.outside_snapshot
        .as_mut()
        .unwrap()
        .retain(|p| p != "/srv" && p != "/root");
    assert_eq!(
        check::stage1(&t).unwrap().outside_unchecked,
        ["/root", "/srv"]
    );
    // The places the sandbox hides: the same rules, with their own code,
    // and never also among those not checked.
    let mut t = s.clone();
    t.outside_sandbox_hidden = vec!["/root".into()];
    assert_eq!(
        check::stage1(&t).unwrap_err().code,
        "bad_outside_sandbox_hidden"
    );
    let mut t = measured.clone();
    t.outside_sandbox_hidden = vec!["/home".into()];
    assert_eq!(
        check::stage1(&t).unwrap_err().code,
        "bad_outside_sandbox_hidden"
    );
    for b in bad {
        let mut t = measured.clone();
        t.outside_sandbox_hidden = b.iter().map(|p| p.to_string()).collect();
        assert_eq!(
            check::stage1(&t).unwrap_err().code,
            "bad_outside_sandbox_hidden",
            "{b:?}"
        );
    }
    let mut t = measured.clone();
    t.outside_sandbox_hidden = vec!["/root".to_string(); check::MAX_OUTSIDE_PATHS + 1];
    assert_eq!(
        check::stage1(&t).unwrap_err().code,
        "bad_outside_sandbox_hidden"
    );
    let mut t = measured.clone();
    t.outside_unchecked = vec!["/srv".into()];
    t.outside_sandbox_hidden = vec!["/root".into(), "/srv".into()];
    t.outside_snapshot.as_mut().unwrap().retain(|p| p != "/srv");
    assert_eq!(
        check::stage1(&t).unwrap_err().code,
        "bad_outside_sandbox_hidden"
    );
    t.outside_sandbox_hidden = vec!["/root".into()];
    let c = check::stage1(&t).unwrap();
    assert_eq!(c.outside_sandbox_hidden, ["/root"]);
    assert_eq!(c.outside_unchecked, ["/srv"]);
    // A path the executor could not have measured stops the CLI.
    for bad in ["var/log", "/var/../etc", "/a b", "/a\u{1b}"] {
        let mut t = s.clone();
        t.outside_snapshot = Some(vec![bad.to_string()]);
        assert_eq!(
            check::stage1(&t).unwrap_err().code,
            "bad_outside_snapshot",
            "{bad}"
        );
    }
    let mut t = s.clone();
    t.outside_snapshot = Some(vec!["/x".to_string(); check::MAX_OUTSIDE_PATHS + 1]);
    assert_eq!(check::stage1(&t).unwrap_err().code, "bad_outside_snapshot");
}

fn have_ssh_keygen() -> bool {
    std::process::Command::new("ssh-keygen")
        .arg("-?")
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
}

#[test]
fn sign_with_ssh_keygen_and_approve_both_stages() {
    if !have_ssh_keygen() {
        if std::env::var_os("PEZATE_REQUIRE_SSH_KEYGEN").is_some() {
            panic!("ssh-keygen is required");
        }
        eprintln!("skipped: ssh-keygen not found");
        return;
    }
    let dir = std::env::temp_dir().join(format!("pezate-cli-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("id");
    std::fs::write(&path, key().to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let (mut x, s) = shown();
    let c = check::stage1(&s).unwrap();
    let sig = sign::sign("ssh-keygen", &path, &c.record_bytes).unwrap();
    let st = x
        .approve("pp-1", &c.plan_hash, c.txn_hash.as_deref(), &sig)
        .unwrap();
    assert_eq!(st, pezate_ipc::State::AwaitingSecond);

    let second = x.show_second("pp-1").unwrap();
    let c2 = check::stage2(&second).unwrap();
    assert_eq!(c2.steps, vec![2]);
    // One no stops everything.
    assert!(!check::confirm_each(&c2.steps, |_| false));
    assert!(check::confirm_each(&c2.steps, |_| true));
    let sig2 = sign::sign("ssh-keygen", &path, &c2.second_bytes).unwrap();
    assert_eq!(
        x.approve_dangerous("pp-1", &c2.plan_hash, &sig2).unwrap(),
        pezate_ipc::State::Approved
    );

    // A stage-2 answer whose stage-1 record dropped the marked step.
    let mut bad = second.clone();
    let mut first = pezate_approval::record::parse_stage1(bad.stage1.as_bytes()).unwrap();
    first.second_stage.clear();
    bad.stage1 = String::from_utf8(pezate_approval::record::to_bytes(&first).unwrap()).unwrap();
    assert_eq!(check::stage2(&bad).unwrap_err().code, "marked_step_missing");
    // A stage-2 answer with a different resolution than was approved.
    let mut moved = second.clone();
    moved.resolution.as_mut().unwrap().changes[0].to = Some("9.9-9".into());
    assert_eq!(check::stage2(&moved).unwrap_err().code, "txn_hash_differs");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn package_facts_are_checked_and_their_marks_recomputed() {
    use pezate_exec::origin::{Origin, OriginKind};
    let (_, s) = shown();
    // Facts the executor did not make, with the hash fixed up: the CLI
    // recomputes the marks from them and sees the executor's differ.
    let mut t = s.clone();
    let res = t.resolution.as_mut().unwrap();
    res.changes[0].origin = Some(Origin {
        kind: OriginKind::OtherRepository,
        installed_in: vec!["ppa.example_dists_stable_".into()],
        target_in: vec![],
    });
    t.txn_hash = Some(pezate_exec::txn_hash(res).unwrap());
    assert_eq!(check::stage1(&t).unwrap_err().to_string(), "marks_differ");
    // Only in the dpkg status: a fact, not a mark, so the executor's
    // marks (none from the facts) still match.
    let mut t = s.clone();
    let res = t.resolution.as_mut().unwrap();
    res.changes[0].origin = Some(Origin {
        kind: OriginKind::NotInRepository,
        installed_in: vec![],
        target_in: vec![],
    });
    t.txn_hash = Some(pezate_exec::txn_hash(res).unwrap());
    assert_ne!(
        check::stage1(&t).map(|_| ()).map_err(|e| e.to_string()),
        Err("marks_differ".to_string())
    );
    // Facts in a shape the executor never makes are refused before use.
    let mut t = s.clone();
    let res = t.resolution.as_mut().unwrap();
    res.changes[0].origin = Some(Origin {
        kind: OriginKind::Archive,
        installed_in: vec!["evil\u{1b}[2J".into()],
        target_in: vec![],
    });
    t.txn_hash = Some(pezate_exec::txn_hash(res).unwrap());
    assert_eq!(
        check::stage1(&t).unwrap_err().to_string(),
        "bad_package_facts"
    );
}

// ------------------------------------------------------------ rollback

pub(crate) fn ssh_sign(ns: &str, msg: &[u8]) -> Vec<u8> {
    key()
        .sign(ns, ssh_key::HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

/// pp-1 approved in both stages and run through its first check: it is
/// `verifying`, a state a manual rollback may start from.
fn applied() -> Executor<Fake> {
    let (mut x, s) = shown();
    let c = check::stage1(&s).unwrap();
    let sig = ssh_sign(pezate_approval::NAMESPACE, &c.record_bytes);
    x.approve("pp-1", &c.plan_hash, c.txn_hash.as_deref(), &sig)
        .unwrap();
    let second = x.show_second("pp-1").unwrap();
    let c2 = check::stage2(&second).unwrap();
    let sig2 = ssh_sign(pezate_approval::NAMESPACE, &c2.second_bytes);
    x.approve_dangerous("pp-1", &c2.plan_hash, &sig2).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!(out.state, pezate_ipc::State::Verifying, "{:?}", out.reason);
    x
}

#[test]
fn a_true_rollback_answer_passes_and_is_shown() {
    let mut x = applied();
    let s = x.show_rollback("pp-1").unwrap();
    let c = check::rollback(&s).unwrap();
    assert_eq!(c.state, pezate_ipc::State::Verifying);
    assert_eq!(c.snapshot, "s");
    assert_eq!(c.plan_hash, s.plan_hash);
    assert_eq!(c.record_bytes, s.record.as_bytes());

    use pezate_render::heading as h;
    let screen = crate::screen::rollback(&c);
    // Every label, in screen order, then every warning, in order.
    let mut at = 0;
    for label in h::ROLLBACK_SCREEN {
        let i = screen[at..]
            .find(label)
            .unwrap_or_else(|| panic!("{label} missing or out of order:\n{screen}"));
        at += i + label.len();
    }
    let warn = screen.find(h::ROLLBACK_WARNINGS_HEADING).unwrap();
    let mut at = warn;
    for l in h::ROLLBACK_WARNINGS {
        let i = screen[at..].find(l).unwrap();
        at += i + l.len();
    }
    assert!(screen.contains("Current state: verifying\n"));
    assert!(screen.contains("Snapshot to return to: s\n"));
    assert!(screen.contains(&format!("Sign before: {}\n", c.record.not_after)));
    assert!(screen.contains("upgrade package openssl from 1.0-1 to 1.0-2"));
    assert!(screen.ends_with(&format!("plan_hash {}\n", c.plan_hash)));
    assert!(screen.is_ascii());

    let j = crate::screen::rollback_json(&c);
    assert_eq!(j["plan_id"], "pp-1");
    assert_eq!(j["plan_hash"], c.plan_hash.as_str());
    assert_eq!(j["state"], "verifying");
    assert_eq!(j["snapshot"], "s");
    assert_eq!(j["approval_id"], c.record.approval_id.as_str());
    assert_eq!(j["not_after"], c.record.not_after.as_str());
    assert_eq!(j.as_object().unwrap().len(), 6);

    // The record signed in the rollback namespace is accepted.
    let sig = ssh_sign(pezate_approval::ROLLBACK_NAMESPACE, &c.record_bytes);
    let got = x.rollback_manual("pp-1", false, &sig).unwrap();
    assert_eq!(got.state, pezate_ipc::State::RolledBack);
}

#[test]
fn tampered_rollback_answers_are_refused() {
    use pezate_approval::rollback as rb;
    let mut x = applied();
    let s = x.show_rollback("pp-1").unwrap();
    let rewrite = |s: &mut pezate_exec::ShownRollback, f: &dyn Fn(&mut rb::Rollback)| {
        let mut r = rb::parse(s.record.as_bytes()).unwrap();
        f(&mut r);
        s.record = String::from_utf8(rb::to_bytes(&r).unwrap()).unwrap();
    };
    type Tamper = Box<dyn Fn(&mut pezate_exec::ShownRollback)>;
    let cases: Vec<(Tamper, &str)> = vec![
        (
            Box::new(|s| s.plan_hash = format!("sha256:{}", "b".repeat(64))),
            "plan_hash_differs",
        ),
        (
            Box::new(|s| s.state = pezate_ipc::State::Approved),
            "rollback_state_not_allowed",
        ),
        // The answer and the record disagree on the state or the snapshot.
        (
            Box::new(|s| s.state = pezate_ipc::State::Done),
            "record_differs",
        ),
        (Box::new(|s| s.snapshot = "t".into()), "record_differs"),
        (Box::new(|s| s.snapshot = "a b".into()), "bad_snapshot"),
        (
            Box::new(move |s| rewrite(s, &|r| r.plan_hash = format!("sha256:{}", "c".repeat(64)))),
            "record_differs",
        ),
        (
            Box::new(move |s| rewrite(s, &|r| r.host_id = "f".repeat(32))),
            "record_differs",
        ),
        (
            Box::new(move |s| rewrite(s, &|r| r.plan_id = "pp-2".into())),
            "record_differs",
        ),
        (Box::new(|s| s.format = "tar".into()), "bad_format"),
    ];
    for (tamper, code) in cases {
        let mut t = s.clone();
        tamper(&mut t);
        assert_eq!(check::rollback(&t).unwrap_err().code, code);
    }
    // A stage-1 record handed out as a rollback record.
    let (_, first) = shown();
    let mut t = s.clone();
    t.record = first.record;
    assert_eq!(check::rollback(&t).unwrap_err().code, "bad_record");
}

#[test]
fn sign_a_rollback_with_ssh_keygen() {
    if !have_ssh_keygen() {
        if std::env::var_os("PEZATE_REQUIRE_SSH_KEYGEN").is_some() {
            panic!("ssh-keygen is required");
        }
        eprintln!("skipped: ssh-keygen not found");
        return;
    }
    let dir = std::env::temp_dir().join(format!("pezate-cli-rb-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("id");
    std::fs::write(&path, key().to_openssh(LineEnding::LF).unwrap().as_bytes()).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let mut x = applied();
    let c = check::rollback(&x.show_rollback("pp-1").unwrap()).unwrap();
    // An approval signature is refused; a rollback signature is accepted.
    let wrong = sign::sign("ssh-keygen", &path, &c.record_bytes).unwrap();
    assert_eq!(
        x.rollback_manual("pp-1", false, &wrong).unwrap_err().code,
        "wrong_namespace"
    );
    let sig = sign::sign_rollback("ssh-keygen", &path, &c.record_bytes).unwrap();
    assert!(x.rollback_manual("pp-1", false, &sig).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `show` answer's warnings reach the screen (before the question) and
/// the JSON; an answer without them, as an older executor sends, is valid.
#[test]
fn show_warnings_reach_the_text_and_the_json() {
    use pezate_render::heading as h;
    let (_, s) = shown();
    // None: the field is left out, nothing is printed, the JSON has [].
    assert!(s.warnings.is_empty());
    let v = serde_json::to_value(&s).unwrap();
    assert!(v.get("warnings").is_none());
    assert_eq!(serde_json::from_value::<pezate_exec::Shown>(v).unwrap(), s);
    let c = check::stage1(&s).unwrap();
    assert_eq!(crate::screen::show_warnings(&c), "");
    let j = crate::screen::show_json(&c);
    assert_eq!(j["warnings"], serde_json::json!([]));
    assert_eq!(j["plan_hash"], serde_json::json!(c.plan_hash));
    assert_eq!(j["second_stage"], serde_json::json!([2]));
    // One `file_steps` entry per file step, each with the fixed notice.
    let files: Vec<serde_json::Value> = c
        .proc
        .steps
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s, pezate_plan_model::Step::File(_)))
        .map(|(i, _)| serde_json::json!({ "step": i, "notice": h::FILE_STEP_NOTICE }))
        .collect();
    assert_eq!(j["file_steps"], serde_json::Value::Array(files));

    // A cloned host: the executor sets it, show carries it.
    let mut x = executor();
    x.set_host_id_cloned(true);
    assert_eq!(x.warnings(), vec![pezate_ipc::warning::HOST_ID_CLONED]);
    let b = procedure();
    x.submit(&b).unwrap();
    x.audit_result(
        "pp-1",
        &plan::hash_bytes(&b),
        &audit(AuditOutcome::NoLevelBSteps, None, vec![]),
    )
    .unwrap();
    let s = x.show("pp-1").unwrap();
    assert_eq!(s.warnings, vec!["host_id_cloned".to_string()]);
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["warnings"], serde_json::json!(["host_id_cloned"]));
    let c = check::stage1(&s).unwrap();
    let (_, text) = h::STATUS_WARNINGS
        .iter()
        .find(|(code, _)| *code == "host_id_cloned")
        .unwrap();
    assert_eq!(
        crate::screen::show_warnings(&c),
        format!("{}: host_id_cloned: {text}\n", h::WARNING)
    );
    assert!(text.contains("check before approving"));
    assert_eq!(
        crate::screen::show_json(&c)["warnings"],
        serde_json::json!(["host_id_cloned"])
    );

    // An unknown code is printed alone, escaped.
    let mut t = s.clone();
    t.warnings = vec!["new\u{1b}code".into()];
    let c = check::stage1(&t).unwrap();
    let out = crate::screen::show_warnings(&c);
    assert!(out.starts_with("Warning: new"), "{out}");
    assert!(!out.contains('\u{1b}'), "{out}");
}

/// A procedure the planner marked `notices_incomplete` (made during a
/// first fill): `show` and `approve` say that not all notices have been
/// read yet, in the text and the JSON, from the mark in the signed bytes,
/// with the progress while the fill goes on and without it once it has
/// ended. An unmarked procedure gives nothing, even during a fill.
#[test]
fn show_tells_a_first_fill() {
    use crate::status::collector::{self, Collector};
    let (_, s) = shown_of(procedure_marked(true));
    let c = check::stage1(&s).unwrap();
    assert!(c.proc.notices_incomplete);
    // In the stored bytes, which the plan hash covers.
    assert!(s.plan.contains("\"notices_incomplete\":true"));
    let status = collector::tests::first_fill_fixture();
    let now = pezate_ipc::utc::parse("2026-11-24T06:00:00Z").unwrap();
    let col = Collector {
        warnings: collector::warnings(&status, now),
        status: Some(status),
        now: Some(now),
    };
    let text = crate::screen::first_fill_lines(&c.proc, &col);
    assert_eq!(
        text,
        format!(
            "Warning: feed_first_fill_in_progress: {}\n{}\n",
            pezate_render::heading::FIRST_FILL_PLAN,
            collector::warning_line(&col.warnings[0])
        )
    );
    assert!(
        text.contains("not all notices have been read yet"),
        "{text}"
    );
    // The progress line, with no time.
    assert!(
        text.contains(
            "\nCollector warning: feed_first_fill_in_progress: First fill of the \
             vulnerability sources: 1000 of 8500 done (ubuntu-usn). The first fill usually \
             takes 2 to 3 hours (mostly downloading).\n"
        ),
        "{text}"
    );
    assert!(!text.contains("estimated end"), "{text}");
    let mut v = crate::screen::show_json(&c);
    crate::screen::add_first_fill(&mut v, &c.proc, &col);
    assert_eq!(
        v["warnings"],
        serde_json::json!(["feed_first_fill_in_progress"])
    );
    assert_eq!(v["first_fill"][0]["fetched"], 1000);
    assert_eq!(v["first_fill"][0]["listed"], 8500);
    assert_eq!(v["first_fill"][0]["estimated_end"], serde_json::Value::Null);
    // The fill has ended since: the warning stays, without progress.
    let ended = Collector {
        warnings: Vec::new(),
        status: None,
        now: Some(now),
    };
    assert_eq!(
        crate::screen::first_fill_lines(&c.proc, &ended),
        format!(
            "Warning: feed_first_fill_in_progress: {}\n",
            pezate_render::heading::FIRST_FILL_PLAN
        )
    );
    let mut v = crate::screen::show_json(&c);
    crate::screen::add_first_fill(&mut v, &c.proc, &ended);
    assert_eq!(
        v["warnings"],
        serde_json::json!(["feed_first_fill_in_progress"])
    );
    assert_eq!(v["first_fill"], serde_json::json!([]));
    // An unmarked procedure: nothing, even while a fill goes on.
    let (_, s) = shown();
    let c = check::stage1(&s).unwrap();
    assert!(!c.proc.notices_incomplete);
    assert_eq!(crate::screen::first_fill_lines(&c.proc, &col), "");
    let mut v = crate::screen::show_json(&c);
    crate::screen::add_first_fill(&mut v, &c.proc, &col);
    assert_eq!(v, crate::screen::show_json(&c));
}

/// A procedure the planner marked `osv_upstream_old_hours` (made from
/// the OSV feed while its index had stopped moving): `show` and
/// `approve` print the fixed line first under the facts heading, before
/// any package, and `show --json` adds the code and the hours. An
/// unmarked procedure gives neither.
#[test]
fn show_tells_a_feed_whose_upstream_stopped() {
    let line = pezate_render::heading::upstream_old_plan_line(100);
    let (_, s) = shown_of(procedure_edited(|p| p.osv_upstream_old_hours = Some(100)));
    // In the stored bytes, which the plan hash covers.
    assert!(
        s.plan.contains("\"osv_upstream_old_hours\":100"),
        "{}",
        s.plan
    );
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.proc.osv_upstream_old_hours, Some(100));
    let screen = crate::screen::approve_screen(
        &c,
        None,
        &crate::status::collector::Collector {
            warnings: Vec::new(),
            status: None,
            now: None,
        },
        &|_| None,
    );
    // Computed by the planner: first under the heading of its claims,
    // not among the facts pezate computed.
    let claims = format!("\n== {} ==\n", pezate_render::heading::PLANNER_CLAIMS);
    assert!(
        screen.contains(&format!("{claims}{line}\n")),
        "first under the planner's heading:\n{screen}"
    );
    let facts = format!("== {} ==\n", pezate_render::heading::FACTS);
    assert!(
        !screen.contains(&format!("{facts}{line}\n")),
        "not under the facts heading:\n{screen}"
    );
    assert!(
        screen.find(&facts).unwrap() < screen.find(&claims).unwrap(),
        "{screen}"
    );
    assert!(line.starts_with("Warning: osv_upstream_old: "), "{line}");
    assert!(line.contains(" 100 hours"), "{line}");
    assert_eq!(screen.matches(&line).count(), 1, "{screen}");
    let v = crate::screen::show_json(&c);
    assert_eq!(v["warnings"], serde_json::json!(["osv_upstream_old"]));
    assert_eq!(v["osv_upstream_old_hours"], 100);
    // Fresh: no line, no key.
    let (_, s) = shown();
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.proc.osv_upstream_old_hours, None);
    let screen = crate::screen::stage1(
        &c.proc,
        c.resolution.as_ref(),
        &c.marks,
        None,
        &[],
        &[],
        &|_| None,
    );
    assert!(!screen.contains("osv_upstream_old"), "{screen}");
    let v = crate::screen::show_json(&c);
    assert_eq!(v["warnings"], serde_json::json!([]));
    assert!(v.get("osv_upstream_old_hours").is_none(), "{v}");
}

/// The upstream-old mark is in the bytes the plan hash covers, so an
/// executor cannot drop it from what it shows.
#[test]
fn an_upstream_old_mark_taken_out_is_refused() {
    let (_, s) = shown_of(procedure_edited(|p| p.osv_upstream_old_hours = Some(100)));
    let mut t = s.clone();
    t.plan = t.plan.replace(",\"osv_upstream_old_hours\":100", "");
    assert_ne!(t.plan, s.plan);
    assert_eq!(
        plan::parse(t.plan.as_bytes())
            .unwrap()
            .osv_upstream_old_hours,
        None
    );
    assert_eq!(check::stage1(&t).unwrap_err().code, "plan_hash_differs");
}

/// The planner's list of `total` affected packages left out, listing
/// `pkg00`, `pkg01`, ... up to the limit.
fn not_planned(total: u64) -> plan::AffectedNotPlanned {
    let listed = total.min(plan::MAX_NOT_PLANNED_LISTED as u64);
    plan::AffectedNotPlanned {
        total,
        packages: (0..listed)
            .map(|i| plan::NotPlannedPackage {
                name: format!("pkg{i:02}"),
                open_cves: i + 1,
            })
            .collect(),
    }
}

/// The collector of a screen that has nothing to say about the feeds.
fn no_collector() -> crate::status::collector::Collector {
    crate::status::collector::Collector {
        warnings: Vec::new(),
        status: None,
        now: None,
    }
}

/// The last line of the `pezate approve` screen, right before the
/// question, is the hash of the procedure and the id of the record to
/// sign, in one line, as the last line of the `pezate rollback` screen
/// is its `plan_hash` line.
#[test]
fn approve_ends_with_the_plan_hash_and_the_approval_id() {
    let (_, s) = shown();
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.plan_hash.len(), "sha256:".len() + 64, "{}", c.plan_hash);
    assert!(!c.record.approval_id.is_empty());
    let want = format!(
        "plan_hash {} approval_id {}",
        c.plan_hash, c.record.approval_id
    );
    assert_eq!(crate::screen::signed_ids_line(&c), format!("{want}\n"));
    let screen = crate::screen::approve_screen(&c, None, &no_collector(), &|_| None);
    assert_eq!(screen.lines().last(), Some(want.as_str()), "{screen}");
    assert!(screen.ends_with(&format!("\n{want}\n")), "{screen}");
    assert_eq!(screen.matches("plan_hash ").count(), 1, "{screen}");
    assert_eq!(screen.matches(" approval_id ").count(), 1, "{screen}");
    // With the planner's lists and a marked feed on the screen too.
    let (_, s) = shown_of(procedure_edited(|p| {
        p.osv_upstream_old_hours = Some(100);
        p.affected_not_planned = Some(not_planned(2));
    }));
    let c = check::stage1(&s).unwrap();
    let want = format!(
        "plan_hash {} approval_id {}",
        c.plan_hash, c.record.approval_id
    );
    let screen = crate::screen::approve_screen(&c, None, &no_collector(), &|_| None);
    assert_eq!(screen.lines().last(), Some(want.as_str()), "{screen}");
    // The values are shown escaped, whatever they hold.
    let mut odd = c;
    odd.plan_hash = "a\u{1b}[2Jb".into();
    odd.record.approval_id = "c\nd".into();
    let line = crate::screen::signed_ids_line(&odd);
    assert_eq!(line.matches('\n').count(), 1, "{line:?}");
    assert!(line.ends_with('\n') && !line.contains('\u{1b}'), "{line:?}");
}

/// What the planner computed is shown under the heading of the planner's
/// claims: the marked feed first, then the CVEs, then the affected
/// packages the plan leaves out, and none of them under the heading of
/// pezate's own facts.
#[test]
fn the_planners_lists_stand_under_its_heading() {
    let (_, s) = shown_of(procedure_edited(|p| {
        p.osv_upstream_old_hours = Some(100);
        p.affected_not_planned = Some(not_planned(2));
    }));
    let c = check::stage1(&s).unwrap();
    let screen = crate::screen::approve_screen(&c, None, &no_collector(), &|_| None);
    let lines: Vec<&str> = screen.lines().collect();
    let at = |start: &str| {
        lines
            .iter()
            .position(|l| l.starts_with(start))
            .unwrap_or_else(|| panic!("{start}:\n{screen}"))
    };
    let facts = at("== What will change (facts computed by pezate) ==");
    let claims = at("== Claims from the planner (checked by the planner only) ==");
    let old = at("Warning: osv_upstream_old: ");
    let cves = at("CVEs the plan says it fixes");
    let left_out = at(
        "Affected packages not in this plan (computed by the planner, not checked by the host):",
    );
    assert!(facts < claims, "{screen}");
    assert_eq!(old, claims + 1, "{screen}");
    assert_eq!(cves, old + 1, "{screen}");
    assert!(cves < left_out, "{screen}");
    // No other heading between the planner's heading and its lists.
    for l in &lines[claims + 1..=left_out] {
        assert!(!l.starts_with("== "), "{l}\n{screen}");
    }
    // The package lines are data and stay as they are.
    assert_eq!(lines[left_out + 2], "  pkg00  open CVEs: 1", "{screen}");
}

/// A procedure whose upgrade the planner listed in `fixed_unverified`:
/// `approve` and `show` print the fixed line right under that step and
/// no other, and `show --json` adds the code and the list. A procedure
/// without it gives neither.
#[test]
fn show_tells_a_fixed_version_not_verified() {
    let line = pezate_render::heading::FIXED_UNVERIFIED;
    let (_, s) = shown_of(procedure_edited(|p| p.fixed_unverified = vec![1]));
    assert!(s.plan.contains("\"fixed_unverified\":[1]"), "{}", s.plan);
    let c = check::stage1(&s).unwrap();
    let screen = crate::screen::approve_screen(
        &c,
        None,
        &crate::status::collector::Collector {
            warnings: Vec::new(),
            status: None,
            now: None,
        },
        &|_| None,
    );
    let step = format!(
        "{}\n      {line}\n",
        crate::screen::step_line(&c.proc.steps[1])
    );
    assert!(screen.contains(&step), "{screen}");
    assert_eq!(screen.matches(line).count(), 1, "{screen}");
    assert!(line.starts_with("fixed version not verified"));
    let v = crate::screen::show_json(&c);
    assert_eq!(v["warnings"], serde_json::json!(["fixed_unverified"]));
    assert_eq!(v["fixed_unverified"], serde_json::json!([1]));
    // None: no line, no key.
    let (_, s) = shown();
    let c = check::stage1(&s).unwrap();
    let screen = crate::screen::stage1(&c.proc, None, &c.marks, None, &[], &[], &|_| None);
    assert!(!screen.contains(line), "{screen}");
    let v = crate::screen::show_json(&c);
    assert!(v.get("fixed_unverified").is_none());
    assert!(!v["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w == "fixed_unverified"));
}

/// A procedure whose upgrade the planner listed in `to_replaced`:
/// `approve` and `show` print the fixed sentence right under that step
/// and no other, and `show --json` gives the list (no warning). A
/// procedure without it gives neither. The six tables carry the
/// sentence.
#[test]
fn show_tells_a_replaced_target_version() {
    let line = pezate_render::heading::TO_REPLACED;
    assert_eq!(
        line,
        "pezate replaced the version the AI proposed with the newest version in this host's apt lists, which also fixes the CVEs listed for this step."
    );
    let (_, s) = shown_of(procedure_edited(|p| {
        p.to_replaced = vec![plan::ToReplaced {
            step: 1,
            proposed: "1.0-1.1".into(),
            used: "1.0-2".into(),
        }]
    }));
    assert!(
        s.plan
            .contains("\"to_replaced\":[{\"proposed\":\"1.0-1.1\",\"step\":1,\"used\":\"1.0-2\"}]"),
        "{}",
        s.plan
    );
    let c = check::stage1(&s).unwrap();
    let screen = crate::screen::approve_screen(
        &c,
        None,
        &crate::status::collector::Collector {
            warnings: Vec::new(),
            status: None,
            now: None,
        },
        &|_| None,
    );
    let step = format!(
        "{}\n      {line}\n",
        crate::screen::step_line(&c.proc.steps[1])
    );
    assert!(screen.contains(&step), "{screen}");
    assert_eq!(screen.matches(line).count(), 1, "{screen}");
    let shown_screen = crate::screen::stage1(&c.proc, None, &c.marks, None, &[], &[], &|_| None);
    assert!(shown_screen.contains(&step), "{shown_screen}");
    let v = crate::screen::show_json(&c);
    assert_eq!(v["warnings"], serde_json::json!([]));
    assert_eq!(
        v["to_replaced"],
        serde_json::json!([{"step": 1, "proposed": "1.0-1.1", "used": "1.0-2"}])
    );
    // None: no line, no key.
    let (_, s) = shown();
    let c = check::stage1(&s).unwrap();
    let screen = crate::screen::stage1(&c.proc, None, &c.marks, None, &[], &[], &|_| None);
    assert!(!screen.contains(line), "{screen}");
    assert!(crate::screen::show_json(&c).get("to_replaced").is_none());
    let errors = pezate_i18n::check_keyed("show.", crate::screen::KEYED, crate::screen::VERBATIM);
    assert!(errors.is_empty(), "{errors:#?}");
}

/// A procedure the planner marked `affected_not_planned`: `approve` and
/// `show` print the fixed section after the machine facts and before
/// the planner's claims and the AI's explanation, with each listed
/// package and its open CVEs, how many more there are, and where the
/// full list is; `show --json` adds the code and the list. A procedure
/// without it gives neither.
#[test]
fn show_tells_the_affected_packages_not_planned() {
    let (_, s) = shown_of(procedure_edited(|p| {
        p.affected_not_planned = Some(not_planned(23));
        p.explain = Some("All packages are planned.".into());
    }));
    assert!(s.plan.contains("\"affected_not_planned\":{"), "{}", s.plan);
    let c = check::stage1(&s).unwrap();
    let screen = crate::screen::approve_screen(
        &c,
        None,
        &crate::status::collector::Collector {
            warnings: Vec::new(),
            status: None,
            now: None,
        },
        &|_| None,
    );
    let heading = format!("\n{}\n", pezate_render::heading::NOT_PLANNED_LINE);
    assert_eq!(
        heading,
        "\nAffected packages not in this plan (computed by the planner, not checked by the host):\n"
    );
    let at = screen.find(&heading).unwrap_or_else(|| panic!("{screen}"));
    let rest = &screen[at + heading.len()..];
    let mut want = format!("{}\n", pezate_render::heading::NOT_PLANNED_LEAD);
    for i in 0..20 {
        want.push_str(&format!("  pkg{i:02}  open CVEs: {}\n", i + 1));
    }
    want.push_str("  and 3 more\n");
    want.push_str(pezate_render::heading::NOT_PLANNED_WHERE);
    want.push('\n');
    assert!(rest.starts_with(&want), "{screen}");
    // Computed by the planner: after every machine fact, under the
    // heading of the planner's claims, after the CVEs it lists and
    // before the AI's text; no heading of its own takes it out of there.
    let boot = screen
        .find(pezate_render::heading::BOOT_NOT_ROLLED_BACK)
        .unwrap();
    let claims = screen
        .find(&format!("== {} ==", pezate_render::heading::PLANNER_CLAIMS))
        .unwrap();
    let cves = screen.find(pezate_render::heading::CVES_CLAIMED).unwrap();
    let ai = screen.find(pezate_render::heading::AI_EXPLANATION).unwrap();
    assert!(
        boot < claims && claims < cves && cves < at && at < ai,
        "{screen}"
    );
    assert!(!screen[claims + 3..at].contains("\n== "), "{screen}");
    assert!(
        !screen.contains(&format!("== {} ==", pezate_render::heading::NOT_PLANNED)),
        "{screen}"
    );
    assert_eq!(screen.matches(&heading).count(), 1, "{screen}");
    let v = crate::screen::show_json(&c);
    assert_eq!(v["warnings"], serde_json::json!(["affected_not_planned"]));
    assert_eq!(v["affected_not_planned"]["total"], 23);
    assert_eq!(v["affected_not_planned"]["packages"][0]["name"], "pkg00");
    assert_eq!(v["affected_not_planned"]["packages"][19]["open_cves"], 20);
    // Every package listed: no "and ... more".
    let (_, s) = shown_of(procedure_edited(|p| {
        p.affected_not_planned = Some(not_planned(2));
    }));
    let c = check::stage1(&s).unwrap();
    let screen = crate::screen::stage1(&c.proc, None, &c.marks, None, &[], &[], &|_| None);
    assert!(screen.contains("  pkg01  open CVEs: 2\n"), "{screen}");
    assert!(!screen.contains(" more\n"), "{screen}");
    // None: no section, no key.
    let (_, s) = shown();
    let c = check::stage1(&s).unwrap();
    let screen = crate::screen::stage1(&c.proc, None, &c.marks, None, &[], &[], &|_| None);
    assert!(
        !screen.contains(pezate_render::heading::NOT_PLANNED),
        "{screen}"
    );
    let v = crate::screen::show_json(&c);
    assert_eq!(v["warnings"], serde_json::json!([]));
    assert!(v.get("affected_not_planned").is_none(), "{v}");
}

/// The list is in the bytes the plan hash covers: an executor that
/// shows the procedure with it taken out is refused, so it cannot hide
/// the affected packages the plan leaves out.
#[test]
fn affected_not_planned_taken_out_is_refused() {
    let (_, s) = shown_of(procedure_edited(|p| {
        p.affected_not_planned = Some(not_planned(1));
    }));
    let mut t = s.clone();
    let field = "\"affected_not_planned\":{\"packages\":[{\"name\":\"pkg00\",\"open_cves\":1}],\"total\":1},";
    assert!(t.plan.contains(field), "{}", t.plan);
    t.plan = t.plan.replace(field, "");
    assert_eq!(
        plan::parse(t.plan.as_bytes()).unwrap().affected_not_planned,
        None
    );
    assert_eq!(check::stage1(&t).unwrap_err().code, "plan_hash_differs");
}

/// The first-fill mark is in the bytes the plan hash covers: an executor
/// that shows a marked procedure with the mark taken out (the rest of
/// the answer as it was) is refused, so it cannot hide that the plan was
/// made before all notices were read.
#[test]
fn a_mark_taken_out_of_the_shown_bytes_is_refused() {
    let (_, s) = shown_of(procedure_marked(true));
    assert!(check::stage1(&s).unwrap().proc.notices_incomplete);
    let mut t = s.clone();
    t.plan = t.plan.replace(",\"notices_incomplete\":true", "");
    assert_ne!(t.plan, s.plan);
    // Still a canonical procedure on its own: the hash is what refuses it.
    let unmarked = plan::parse(t.plan.as_bytes()).unwrap();
    assert!(!unmarked.notices_incomplete);
    assert_eq!(check::stage1(&t).unwrap_err().code, "plan_hash_differs");
}

/// `show` carries the executor's configuration hash; when the file
/// now differs, the warning is the first line, before the screen, and is
/// added to the JSON warnings. An answer without the hash, as an older
/// executor sends, gives no warning.
#[test]
fn a_stale_executor_configuration_heads_show() {
    let (_, s) = shown();
    assert_eq!(s.config_sha256, None);
    let v = serde_json::to_value(&s).unwrap();
    assert!(v.get("config_sha256").is_none());
    let c = check::stage1(&s).unwrap();
    let now = pezate_plan_model::config_hash::sha256(b"[allow]\n");
    assert_eq!(crate::screen::config_header(&c, Some(&now)), "");
    assert_eq!(
        crate::screen::show_json_with_config(&c, Some(&now)),
        crate::screen::show_json(&c)
    );

    let loaded = pezate_plan_model::config_hash::sha256(b"");
    let mut x = executor();
    x.set_config_sha256(Some(loaded.clone()));
    let b = procedure();
    x.submit(&b).unwrap();
    x.audit_result(
        "pp-1",
        &plan::hash_bytes(&b),
        &audit(AuditOutcome::NoLevelBSteps, None, vec![]),
    )
    .unwrap();
    let s = x.show("pp-1").unwrap();
    assert_eq!(s.config_sha256.as_deref(), Some(loaded.as_str()));
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["config_sha256"], serde_json::json!(loaded));
    assert_eq!(serde_json::from_value::<pezate_exec::Shown>(v).unwrap(), s);
    let c = check::stage1(&s).unwrap();
    // The same file: nothing.
    assert_eq!(crate::screen::config_header(&c, Some(&loaded)), "");
    assert_eq!(crate::screen::config_header(&c, None), "");
    // Another file: the fixed line, first.
    let head = crate::screen::config_header(&c, Some(&now));
    assert_eq!(
        head,
        "Warning: executor_config_stale: the executor still uses an older configuration; check that no procedure is running, then restart pezated-exec.\n"
    );
    let j = crate::screen::show_json_with_config(&c, Some(&now));
    assert_eq!(j["warnings"], serde_json::json!(["executor_config_stale"]));
    // The warnings after the screen are the executor's only.
    assert_eq!(crate::screen::show_warnings(&c), "");
    // A malformed hash is not compared.
    let mut t = s.clone();
    t.config_sha256 = Some("sha256:zz".into());
    let c = check::stage1(&t).unwrap();
    assert_eq!(c.config_sha256, None);
    assert_eq!(crate::screen::config_header(&c, Some(&now)), "");
}

/// On a host where restore points are turned off, the first
/// line of `pezate show` and `pezate approve` is Depth-A (irreversible
/// apply) with its reason and why, before the protection level; `--json`
/// names the stage. It never says the change can be rolled back. On a
/// `snapper` host there is no such line.
#[test]
fn show_and_approve_start_with_an_irreversible_apply() {
    use pezate_render::heading as h;
    let screen = |backend| {
        let mut x = executor_with(backend);
        let b = procedure();
        x.submit(&b).unwrap();
        x.audit_result(
            "pp-1",
            &plan::hash_bytes(&b),
            &audit(AuditOutcome::NoLevelBSteps, None, vec![]),
        )
        .unwrap();
        let s = x.show("pp-1").unwrap();
        check::stage1(&s).unwrap()
    };
    let c = screen(pezate_exec::RestoreBackend::None);
    let head = crate::screen::protection_header(&c);
    let first = head.lines().next().unwrap();
    assert_eq!(first, h::IRREVERSIBLE_APPLY_LINE);
    assert!(first.starts_with("Depth-A (irreversible apply), restore_disabled_by_admin: "));
    assert_eq!(
        h::IRREVERSIBLE_APPLY_LINE,
        format!(
            "{}, restore_disabled_by_admin: {} {}",
            h::DEPTH_A_IRREVERSIBLE,
            h::IRREVERSIBLE_APPLY_WHY,
            h::IRREVERSIBLE_NOT_YET
        )
    );
    // In this version it is refused before its first step: the screen
    // says so, with the executor's code.
    assert!(first.ends_with("This version does not apply it yet (backend_none_not_ready)."));
    assert_eq!(
        h::IRREVERSIBLE_NOT_YET,
        format!(
            "This version does not apply it yet ({}).",
            pezate_exec::BACKEND_NONE_NOT_READY
        )
    );
    assert!(first.contains("Restore points are turned off on this host"));
    assert!(first.contains("cannot roll this change back"));
    assert!(first.contains("recovering the host is up to you"));
    assert!(first.contains("without warranty (Apache License 2.0, sections 7 and 8)"));
    assert!(!first.contains("administrator") && !first.contains("bears the loss"));
    assert_eq!(head.lines().nth(1), Some("Protection level: Protect-1"));
    let v = crate::screen::show_json(&c);
    assert_eq!(v["stage"], "apply_irreversible");
    assert_eq!(
        v["stage_reasons"],
        serde_json::json!(["restore_disabled_by_admin"])
    );
    assert_eq!(v["restore_backend"], "none");
    // The whole approve screen starts with it too.
    let collector = crate::status::collector::load_from(
        std::path::Path::new("/nonexistent/pezate-collector-status"),
        None,
        None,
    );
    let all = crate::screen::approve_screen(&c, None, &collector, &|_| None);
    assert!(all.starts_with(h::IRREVERSIBLE_APPLY_LINE), "{all}");
    let plain = screen(pezate_exec::RestoreBackend::Snapper);
    assert_eq!(
        crate::screen::protection_header(&plain),
        "Protection level: Protect-1\n"
    );
    assert_eq!(crate::screen::show_json(&plain)["stage"], "apply");
    assert_eq!(
        crate::screen::show_json(&plain)["stage_reasons"],
        serde_json::json!([])
    );
}

/// `pezate show` and `pezate approve` start with the declared protection
/// level, in fixed words, and the fixed sentence when pezate does not
/// apply changes on this host. The executor's code is never printed as
/// it is.
#[test]
fn show_and_approve_head_with_the_protection_level() {
    use pezate_render::heading as h;
    let mut x = executor();
    let b = procedure();
    x.submit(&b).unwrap();
    x.audit_result(
        "pp-1",
        &plan::hash_bytes(&b),
        &audit(AuditOutcome::NoLevelBSteps, None, vec![]),
    )
    .unwrap();
    let s = x.show("pp-1").unwrap();
    assert_eq!(s.protection_level.as_deref(), Some("PL1"));
    let c = check::stage1(&s).unwrap();
    assert_eq!(
        crate::screen::protection_header(&c),
        "Protection level: Protect-1\n"
    );
    assert_eq!(crate::screen::show_json(&c)["protection_level"], "PL1");
    for (code, first) in [
        ("PL2", "Protection level: Protect-2"),
        ("PL3", "Protection level: Protect-3"),
        (
            "not_declared",
            "Protection level: not declared (treated as Protect-2)",
        ),
        (
            "invalid",
            "Protection level: invalid (treated as Protect-2)",
        ),
    ] {
        let mut t = s.clone();
        t.protection_level = Some(code.into());
        let c = check::stage1(&t).unwrap();
        assert_eq!(
            crate::screen::protection_header(&c),
            format!("{first}\n{}\n", h::PROTECTION_LEVEL_NOT_APPLIED)
        );
        assert!(h::PROTECTION_LEVEL_NOT_APPLIED.starts_with(
            "This host is not declared Protect-0 or Protect-1 (it is declared Protect-2 or higher, not declared, or invalid); pezate does not apply changes here"
        ));
    }
    // Anything else, and an older executor: fixed words, never the value.
    for code in [Some("PL9\u{1b}[2J"), Some("pl1"), None] {
        let mut t = s.clone();
        t.protection_level = code.map(str::to_string);
        let c = check::stage1(&t).unwrap();
        assert_eq!(c.protection_level, None);
        assert_eq!(
            crate::screen::protection_header(&c),
            "Protection level: not reported by the executor\n"
        );
        assert!(crate::screen::show_json(&c)["protection_level"].is_null());
    }
}

/// The approval screen's default checks state the executor's number of
/// restarts by itself that fail the watch, as its `show` answer gives it
/// for the host's level (3 or more at Protect-0 and Protect-1; `show`
/// refuses at any other level), "even once" for an answer of 1, and no
/// number when an older executor gives none.
#[test]
fn the_default_checks_line_takes_the_number_from_the_show_answer() {
    use pezate_exec::{Declaration, ProtectionLevel};
    use pezate_render::heading as h;
    let clause = h::DEFAULT_CHECKS_RESTARTS;
    let screen_of = |s: &pezate_exec::Shown| {
        let c = check::stage1(s).unwrap();
        let screen = crate::screen::stage1_checked(&c, &|_| None, 80);
        (c.restart_fail_at, screen)
    };
    let line_count = |screen: &str, want: &str| screen.lines().filter(|l| *l == want).count();
    for level in [ProtectionLevel::Pl0, ProtectionLevel::Pl1] {
        let mut x = executor_at(
            pezate_exec::RestoreBackend::Snapper,
            Declaration::Declared(level),
        );
        let b = procedure();
        x.submit(&b).unwrap();
        x.audit_result(
            "pp-1",
            &plan::hash_bytes(&b),
            &audit(AuditOutcome::NoLevelBSteps, None, vec![]),
        )
        .unwrap();
        let s = x.show("pp-1").unwrap();
        assert_eq!(s.restart_fail_at, Some(3), "{level:?}");
        let (n, screen) = screen_of(&s);
        assert_eq!(n, Some(3));
        let want = format!("{}: {}", h::DEFAULT_CHECKS, h::default_checks_line(Some(3)));
        assert!(
            want.ends_with(&format!("{clause} 3 or more times.")),
            "{want}"
        );
        assert_eq!(line_count(&screen, &want), 1, "{screen}");
        // An answer of 1 (the rule at a stricter level) is stated as such.
        let mut one = s.clone();
        one.restart_fail_at = Some(1);
        let (n, screen) = screen_of(&one);
        assert_eq!(n, Some(1));
        let want = format!("{}: {}", h::DEFAULT_CHECKS, h::default_checks_line(Some(1)));
        assert!(want.ends_with(&format!("{clause} even once.")), "{want}");
        assert_eq!(line_count(&screen, &want), 1, "{screen}");
        // An older executor: no number, and none filled in here.
        let mut old = s.clone();
        old.restart_fail_at = None;
        let (n, screen) = screen_of(&old);
        assert_eq!(n, None);
        let want = format!("{}: {}", h::DEFAULT_CHECKS, h::DEFAULT_CHECKS_LINE);
        assert_eq!(line_count(&screen, &want), 1, "{screen}");
        assert!(!screen.contains(clause), "{screen}");
        // 0 is not a number the check uses: left out as well.
        old.restart_fail_at = Some(0);
        assert_eq!(check::stage1(&old).unwrap().restart_fail_at, None);
    }
}

#[test]
fn not_reviewed_is_first_on_the_screen_and_in_both_stages() {
    use pezate_render::heading as h;
    let r = audit(
        AuditOutcome::NotReviewed,
        Some(NotReviewedReason::AiFailed),
        vec![],
    );
    let (mut x, s) = shown_with(&r);
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.marks.not_reviewed, Some(NotReviewedReason::AiFailed));
    let screen = crate::screen::stage1(
        &c.proc,
        c.resolution.as_ref(),
        &c.marks,
        c.outside_snapshot.as_deref(),
        &c.outside_unchecked,
        &c.outside_sandbox_hidden,
        &|_| None,
    );
    let first = screen.lines().next().unwrap();
    assert_eq!(
        first,
        format!("{} ({}: ai_failed)", h::NOT_REVIEWED, h::AUDIT_REASON)
    );
    assert!(screen.contains(&format!(
        "{}:\n  {}\n",
        h::SECOND_STAGE,
        h::MARK_NOT_REVIEWED
    )));
    assert!(!screen.contains(h::NO_SECOND_STAGE));
    let j = crate::screen::show_json(&c);
    assert_eq!(j["not_reviewed"], "ai_failed");
    assert_eq!(j["audit_outcome"], "not_reviewed");

    // Hiding it, or changing what the auditor did, is seen.
    type Tamper = fn(&mut pezate_exec::Shown);
    let cases: [(Tamper, &str); 4] = [
        (|s| s.marks.not_reviewed = None, "marks_differ"),
        (
            |s| {
                s.audit.reason = Some(NotReviewedReason::NoRecording);
                s.marks.not_reviewed = Some(NotReviewedReason::NoRecording);
            },
            "record_differs",
        ),
        (
            |s| {
                s.audit.outcome = AuditOutcome::Reviewed;
                s.audit.reason = None;
                s.marks.not_reviewed = None;
            },
            "record_differs",
        ),
        (|s| s.audit.reason = None, "bad_outcome"),
    ];
    for (tamper, code) in cases {
        let mut t = s.clone();
        tamper(&mut t);
        assert_eq!(check::stage1(&t).unwrap_err().code, code);
    }

    // Stage 2 names it, besides the marked step.
    let sig = ssh_sign(pezate_approval::NAMESPACE, &c.record_bytes);
    x.approve("pp-1", &c.plan_hash, c.txn_hash.as_deref(), &sig)
        .unwrap();
    let c2 = check::stage2(&x.show_second("pp-1").unwrap()).unwrap();
    assert_eq!(c2.not_reviewed.as_deref(), Some("ai_failed"));
    assert_eq!(c2.steps, vec![2]);
}

#[test]
fn auditor_marks_show_their_kind_and_line() {
    use pezate_render::heading as h;
    let r = audit(
        AuditOutcome::Reviewed,
        None,
        vec![AuditMark {
            step: 1,
            line: 0,
            kind: MarkKind::HiddenEffect,
        }],
    );
    let (_, s) = shown_with(&r);
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.marks.auditor_only, vec![1]);
    assert!(c.marks.not_reviewed.is_none());
    let screen = crate::screen::stage1(
        &c.proc,
        c.resolution.as_ref(),
        &c.marks,
        c.outside_snapshot.as_deref(),
        &c.outside_unchecked,
        &c.outside_sandbox_hidden,
        &|_| None,
    );
    assert!(!screen.starts_with(h::NOT_REVIEWED));
    assert!(
        screen.contains(&format!(
            "{}:\n  step  1: hidden_effect, {}\n",
            h::AUDITOR_MARKS,
            h::WHOLE_STEP
        )),
        "{screen}"
    );
    // A kind changed in the answer but not in the marks, or a line the
    // step cannot have, is seen.
    let mut t = s.clone();
    t.audit.marks[0].kind = MarkKind::Unclear;
    assert_eq!(check::stage1(&t).unwrap_err().code, "marks_differ");
    let mut t = s.clone();
    t.audit.marks[0].line = 4;
    t.marks.auditor[0].line = 4;
    assert_eq!(
        check::stage1(&t).unwrap_err().code,
        pezate_exec::BAD_MARK_LINE
    );
}

/// `pezate --version` is the version and the first 12 hexadecimal
/// digits of the commit, and the version alone for any other commit
/// value. No build time.
#[test]
fn the_version_line_names_the_commit_or_nothing() {
    let full = "0123456789abcdef0123456789abcdef01234567";
    assert_eq!(
        crate::version_line("0.1.0", Some(full)),
        "pezate 0.1.0 (preview, 0123456789ab)"
    );
    assert_eq!(
        crate::version_line("0.1.0", Some(&full[..12])),
        "pezate 0.1.0 (preview, 0123456789ab)"
    );
    assert_eq!(
        crate::version_line("0.1.0", Some("ABCDEF012345")),
        "pezate 0.1.0 (preview, ABCDEF012345)"
    );
    let long = format!("{full}0");
    for bad in [
        None,
        Some(""),
        Some(&full[..11]),
        Some(long.as_str()),
        Some("0123456789ag"),
        Some("0123456789ab-dirty"),
        Some(" 0123456789ab"),
        Some("0123456789\u{e9}ab"),
        Some("2026-11-25T00:00:00Z"),
    ] {
        assert_eq!(crate::version_line("0.1.0", bad), "pezate 0.1.0", "{bad:?}");
    }
    // The built one: the crate's version, then the commit when given.
    let v = crate::version();
    let rest = v
        .strip_prefix(&format!("pezate {}", env!("CARGO_PKG_VERSION")))
        .unwrap();
    match option_env!("PEZATE_BUILD_COMMIT") {
        Some(c) if v.contains("(preview, ") => {
            assert_eq!(rest, format!(" (preview, {})", &c[..12]));
        }
        _ => assert_eq!(rest, ""),
    }
}

/// A `show_keep` answer as an executor sends it, for pp-1 stopped for
/// `reason`.
fn shown_keep(reason: &str, person_reason: &str) -> pezate_exec::ShownKeep {
    use pezate_approval::keep as kp;
    let b = procedure();
    let plan_hash = plan::hash_bytes(&b);
    let rec = kp::build(&kp::Fields {
        approval_id: &"1".repeat(32),
        host_id: HOST,
        plan_id: "pp-1",
        plan_hash: &plan_hash,
        state: kp::STATE,
        reason,
        person_reason,
        not_after: "2026-11-21T03:10:00Z",
    })
    .unwrap();
    pezate_exec::ShownKeep {
        format: "deb".into(),
        plan: String::from_utf8(b).unwrap(),
        plan_hash,
        state: pezate_ipc::State::NeedsAttention,
        reason: reason.into(),
        record: String::from_utf8(kp::to_bytes(&rec).unwrap()).unwrap(),
        first_signer: None,
    }
}

#[test]
fn a_true_keep_answer_passes_and_is_shown() {
    use pezate_approval::keep as kp;
    use pezate_render::heading as h;
    let s = shown_keep(pezate_exec::ROLLBACK_MANUAL_REQUIRED, kp::FIXED_BY_HAND);
    let c = check::keep(&s, kp::FIXED_BY_HAND).unwrap();
    assert_eq!(c.record_bytes, s.record.as_bytes());
    let screen = crate::screen::keep(&c);
    assert!(screen.starts_with(h::KEEP_LEAD), "{screen}");
    assert!(!screen.contains(h::KEEP_NO_RESTORE_POINT_LEAD));
    let mut at = 0;
    for label in h::KEEP_SCREEN
        .iter()
        .filter(|l| **l != h::KEEP_NO_RESTORE_POINT_LEAD && **l != h::FIRST_SIGNER)
    {
        let i = screen[at..]
            .find(label)
            .unwrap_or_else(|| panic!("{label} missing or out of order:\n{screen}"));
        at += i + label.len();
    }
    assert!(screen.contains("Current state: needs_attention\n"));
    assert!(screen.contains("Stopped for: rollback_manual_required\n"));
    assert!(screen.contains("Your reason: fixed_by_hand\n"));
    assert!(screen.ends_with(&format!("plan_hash {}\n", c.plan_hash)));
    assert!(screen.is_ascii());

    // Without a restore point: the line before the lead; a first signer
    // is named.
    let mut s = shown_keep(
        pezate_exec::APPLY_FAILED_NO_RESTORE_POINT,
        kp::ACCEPTED_AS_IS,
    );
    let fp = format!("SHA256:{}", "A".repeat(43));
    s.first_signer = Some(fp.clone());
    let c = check::keep(&s, kp::ACCEPTED_AS_IS).unwrap();
    let screen = crate::screen::keep(&c);
    assert!(
        screen.starts_with(h::KEEP_NO_RESTORE_POINT_LEAD),
        "{screen}"
    );
    assert!(screen.contains(&format!("{}: {fp}\n", h::FIRST_SIGNER)));
}

#[test]
fn tampered_keep_answers_are_refused() {
    use pezate_approval::keep as kp;
    let s = shown_keep(pezate_exec::ROLLBACK_MANUAL_REQUIRED, kp::FIXED_BY_HAND);
    // Another reason than the person asked for.
    assert_eq!(
        check::keep(&s, kp::ACCEPTED_AS_IS).unwrap_err().code,
        "record_differs"
    );
    type Tamper = Box<dyn Fn(&mut pezate_exec::ShownKeep)>;
    let cases: Vec<(Tamper, &str)> = vec![
        (
            Box::new(|s| s.plan_hash = format!("sha256:{}", "b".repeat(64))),
            "plan_hash_differs",
        ),
        (
            Box::new(|s| s.state = pezate_ipc::State::Done),
            "keep_state_not_allowed",
        ),
        (
            Box::new(|s| s.reason = pezate_exec::CHECK_DEFINITIONS_CHANGED.into()),
            "record_differs",
        ),
        (
            Box::new(|s| s.first_signer = Some("someone\u{1b}[2J".into())),
            "bad_record",
        ),
        (
            Box::new(|s| {
                s.record = s
                    .record
                    .replace(&"0123456789abcdef".repeat(2), &"f".repeat(32))
            }),
            "record_differs",
        ),
        (Box::new(|s| s.record = "{}".into()), "bad_record"),
        (Box::new(|s| s.format = "tar".into()), "bad_format"),
    ];
    for (i, (tamper, code)) in cases.into_iter().enumerate() {
        let mut t = s.clone();
        tamper(&mut t);
        assert_eq!(
            check::keep(&t, kp::FIXED_BY_HAND).unwrap_err().code,
            code,
            "{i}"
        );
    }
}

/// The status hint of a diff copy to restore by hand names the very
/// command the executor gives, and the approval screens name the fixed
/// sentence whose digest the record carries.
#[test]
fn the_diff_backup_lines_match_the_executor() {
    let cmd = pezate_exec::diff::by_hand_command("pp-1").unwrap();
    let hint = pezate_render::heading::DIFF_MANUAL_RESTORE_NEEDED_HINT;
    assert!(hint.ends_with(&cmd.replace("pp-1", "<plan id>")), "{hint}");
    assert!(pezate_render::heading::AUTO_RESTORE_PARTIAL_HINT.is_ascii());
    assert_eq!(
        pezate_render::heading::DIFF_BACKUP_CHOSEN_OVER_SNAPSHOT_HINT,
        pezate_exec::diff::SNAPSHOT_AVAILABLE_NOTICE
    );
}

/// A procedure that replaced a waiting one says so first, once for each
/// procedure replaced, in `show` and `approve`; the JSON names them; an
/// id that is not a plan id is never printed.
#[test]
fn a_procedure_that_replaced_another_says_so_first() {
    let (_, mut s) = shown();
    assert_eq!(s.supersedes, Vec::<String>::new());
    let plain = check::stage1(&s).unwrap();
    assert_eq!(crate::screen::supersedes_lines(&plain), "");
    assert_eq!(
        crate::screen::show_json(&plain)["supersedes"],
        serde_json::json!([])
    );
    s.supersedes = vec!["pp-0".into(), "pp-9\u{1b}[2J".into(), "pp-old-2".into()];
    let c = check::stage1(&s).unwrap();
    assert_eq!(c.supersedes, ["pp-0", "pp-old-2"]);
    let head = crate::screen::protection_header(&c);
    let lines: Vec<&str> = head.lines().collect();
    assert_eq!(
        lines[0],
        "This procedure replaces pp-0, which was not approved. It may differ from what you reviewed before; read all of it."
    );
    assert_eq!(
        lines[1],
        "This procedure replaces pp-old-2, which was not approved. It may differ from what you reviewed before; read all of it."
    );
    assert!(head.ends_with(&crate::screen::protection_header(&plain)));
    assert!(!head.contains('\u{1b}'));
    assert_eq!(
        crate::screen::show_json(&c)["supersedes"],
        serde_json::json!(["pp-0", "pp-old-2"])
    );
    // The notice is not part of what is signed: the record is the same.
    assert_eq!(c.record_bytes, plain.record_bytes);
}

/// The status sentence of `retain_days_rounded` names the configuration's
/// limit, which is the rollback helper's window.
#[test]
fn the_retain_days_sentence_names_the_limit() {
    let hint = pezate_render::heading::RETAIN_DAYS_ROUNDED_HINT;
    let max = pezate_config::RETAIN_DAYS_MAX;
    assert_eq!(
        pezate_ipc::warning::RETAIN_DAYS_ROUNDED,
        pezate_config::RETAIN_DAYS_ROUNDED
    );
    assert!(hint.contains(&format!("more than {max}, so it is read as {max}:")));
    assert!(hint.contains(&format!("at most {max} days old")));
    assert!(hint.contains(&format!("from 1 to {max}")));
    assert!(hint.contains("(snapshot_too_old)"));
    assert!(hint.is_ascii());
}

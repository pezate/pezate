// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Automatic approval: the decision once, when a procedure starts
//! waiting; the checks again before step 0 (a failure takes it back to a
//! person); the check after the apply (a failure rolls back).

use std::cell::Cell;
use std::rc::Rc;

use super::*;
use crate::auto::{
    self, AutoPackage, DebSeen, GateFacts, Installed, NoteKind, PolicyInForce, Refusal,
    SecurityGate,
};
use crate::data_judge::{
    DataJudge, DataSubject, DataVerdicts, PackageVerdict, Rule, Verdict, When, DATA_RULES,
};

const POLICY: &str = "sha256:5555555555555555555555555555555555555555555555555555555555555555";
/// The `.deb` SHA-256 the signed stanza gives in these tests.
const DEB: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
/// Another file's.
const OTHER_DEB: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

/// A gate that passes every package with its source name from
/// `sources` (else the binary name); from call `change_at` on, it gives
/// other facts. Its cache holds the stanza's `.deb` for the first
/// `debs_ok` reads of the cache, another file after; dpkg's status
/// names `dpkg_source` as the source after the apply, when given.
struct Gate {
    calls: Rc<Cell<u32>>,
    change_at: u32,
    sources: Vec<(String, String)>,
    deb_reads: Rc<Cell<u32>>,
    debs_ok: u32,
    stanza_sha: String,
    dpkg_source: Option<String>,
    /// `"debs"` or `"installed"`: that read fails (the cache or dpkg's
    /// status could not be read).
    fails: &'static str,
}

impl Gate {
    fn source_of(&self, name: &str) -> String {
        self.sources
            .iter()
            .find(|(b, _)| b == name)
            .map_or(name.to_string(), |(_, s)| s.clone())
    }
}

impl SecurityGate for Gate {
    fn check(&mut self, res: &Resolution) -> Result<GateFacts, Refusal> {
        self.calls.set(self.calls.get() + 1);
        let n = self.calls.get();
        let packages = res
            .changes
            .iter()
            .map(|c| AutoPackage {
                name: c.name.clone(),
                source: self.source_of(&c.name),
                version: c.to.clone().unwrap_or_default(),
                arch: c.arch.clone(),
                sha256: self.stanza_sha.clone(),
                size: 1234,
                date: Some(1_795_000_000),
            })
            .collect();
        let facts = if n >= self.change_at {
            "sha256:other"
        } else {
            "sha256:facts"
        };
        Ok(GateFacts {
            packages,
            facts_sha256: facts.into(),
            native_arch: "amd64".into(),
            homedir_leftovers: 2,
        })
    }
    fn debs(&mut self, packages: &[AutoPackage]) -> Result<Vec<DebSeen>, Refusal> {
        self.deb_reads.set(self.deb_reads.get() + 1);
        if self.fails == "debs" {
            return Err(Refusal::new(auto::AUTO_SHA256_MISMATCH));
        }
        let sha = if self.deb_reads.get() <= self.debs_ok {
            DEB
        } else {
            OTHER_DEB
        };
        Ok(packages
            .iter()
            .map(|p| DebSeen {
                file: format!("{}_{}_{}.deb", p.name, p.version, p.arch),
                size: 1234,
                name: p.name.clone(),
                version: p.version.clone(),
                arch: p.arch.clone(),
                sha256: sha.into(),
            })
            .collect())
    }
    fn installed(&mut self, packages: &[AutoPackage]) -> Result<Vec<Installed>, Refusal> {
        if self.fails == "installed" {
            return Err(Refusal::new(auto::AUTO_LISTS_UNREADABLE));
        }
        Ok(packages
            .iter()
            .map(|p| Installed {
                name: p.name.clone(),
                arch: p.arch.clone(),
                version: p.version.clone(),
                source: self.dpkg_source.clone().unwrap_or_else(|| p.source.clone()),
            })
            .collect())
    }
}

fn policy() -> PolicyInForce {
    PolicyInForce {
        policy_sha256: POLICY.into(),
        policy_id: "0123456789abcdef0123456789abcdef".into(),
        not_after: "2026-12-21T04:00:00Z".into(),
        count_24h: 0,
    }
}

/// A PL0 host with a policy in force, openssl shipping nginx.service.
fn pl0(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl0);
    x.host.auto_policy = Some(Ok(policy()));
    x.host.pkg_units = vec![("openssl".into(), vec!["nginx.service".into()])];
    x
}

fn gate(x: &mut Executor<Fake>, change_at: u32, sources: &[(&str, &str)]) -> Rc<Cell<u32>> {
    gate_with(x, change_at, sources, u32::MAX, DEB, None).0
}

/// [`gate`] with the cache's answers and dpkg's source chosen; the calls
/// of the gate and the reads of the cache.
fn gate_with(
    x: &mut Executor<Fake>,
    change_at: u32,
    sources: &[(&str, &str)],
    debs_ok: u32,
    stanza_sha: &str,
    dpkg_source: Option<&str>,
) -> (Rc<Cell<u32>>, Rc<Cell<u32>>) {
    let calls = Rc::new(Cell::new(0));
    let deb_reads = Rc::new(Cell::new(0));
    x.set_auto_gate(Box::new(Gate {
        calls: calls.clone(),
        change_at,
        sources: sources
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        deb_reads: deb_reads.clone(),
        debs_ok,
        stanza_sha: stanza_sha.into(),
        dpkg_source: dpkg_source.map(str::to_string),
        fails: "",
    }));
    (calls, deb_reads)
}

fn note(x: &Executor<Fake>) -> Option<(NoteKind, String)> {
    x.auto_note("pp-1").map(|n| (n.kind, n.code.clone()))
}

fn not_eligible(x: &Executor<Fake>) -> Option<String> {
    match note(x) {
        Some((NoteKind::NotEligible, c)) => Some(c),
        _ => None,
    }
}

#[test]
fn nothing_happens_when_automatic_approval_is_not_asked_for() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let saved = x.host.saved.clone();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(note(&x), None);
    assert_eq!(x.host.saved, saved, "nothing saved");
}

#[test]
fn until_the_security_gate_exists_nothing_is_approved() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(
        not_eligible(&x).as_deref(),
        Some(auto::AUTO_NOT_SECURITY_ORIGIN)
    );
    // Decided once: a later call changes nothing, even with a gate.
    gate(&mut x, 99, &[]);
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    // A person may still approve it.
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
}

#[test]
fn a_low_risk_security_update_is_applied_without_a_person() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    let calls = gate(&mut x, 99, &[]);
    submit(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), unit_active()]),
    )
    .unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    let a = x.auto_approval("pp-1").unwrap().clone();
    assert_eq!(
        (a.policy_sha256.as_str(), a.facts_sha256.as_str()),
        (POLICY, "sha256:facts")
    );
    assert_eq!(a.packages[0].name, "openssl");
    assert_eq!(a.packages[0].sha256, DEB);
    assert_eq!(
        (a.packages[0].size, a.packages[0].date),
        (1234, Some(1_795_000_000))
    );
    // Recorded with the approval: the gate's architecture and the gpgv
    // home entries it could not remove.
    assert_eq!((a.native_arch.as_str(), a.homedir_leftovers), ("amd64", 2));
    assert_eq!(run_done(&mut x).state, State::Done);
    assert_eq!(
        x.auto_approval("pp-1").unwrap().post_check.as_deref(),
        Some("ok")
    );
    // The decision, the check before step 0 and the one after the apply.
    assert_eq!(calls.get(), 3);
}

#[test]
fn the_package_allow_list_holds_for_automatic_approval() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    // Refused at V1: never stored, so never decided.
    x.cfg.package_allow.retain(|p| p != "openssl");
    assert_eq!(
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])),
        Err(no(PACKAGE_NOT_ALLOWED))
    );
    assert!(x.auto_decide("pp-1").is_err());
    assert_eq!(x.state("pp-1"), None);
    // Approved automatically, then the package leaves the list before
    // the run: V2 refuses and nothing is applied.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    x.cfg.package_allow.retain(|p| p != "openssl");
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some(PACKAGE_NOT_ALLOWED))
    );
    assert!(x.host.log.is_empty(), "nothing ran: {:?}", x.host.log);
}

#[test]
fn each_condition_keeps_the_procedure_for_a_person() {
    let k = Key::new(1);
    let inactive = Step::Check(CheckStep {
        kind: plan::CheckKind::UnitInactive,
        name: Some("nginx.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    });
    let restart_other = Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "auditd.service".into(),
    });
    type Setup = fn(&mut Executor<Fake>);
    let cases: Vec<(&str, Vec<Step>, Setup, &str)> = vec![
        (
            "level",
            vec![],
            |x| x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1),
            auto::NOT_PL0,
        ),
        (
            "manual rollback",
            vec![],
            |x| x.cfg.rollback_mode = RollbackMode::Manual,
            auto::AUTO_ROLLBACK_MANUAL,
        ),
        ("paused", vec![], |x| x.pause().unwrap(), auto::AUTO_PAUSED),
        (
            "cap",
            vec![],
            |x| {
                let mut p = policy();
                p.count_24h = auto::AUTO_MAX_PER_DAY;
                x.host.auto_policy = Some(Ok(p));
            },
            auto::AUTO_DAILY_CAP,
        ),
        (
            "policy",
            vec![],
            |x| x.host.auto_policy = Some(Err(auto::POLICY_EXPIRED)),
            auto::POLICY_EXPIRED,
        ),
        (
            "check kind",
            vec![restart_nginx(), inactive],
            |_| {},
            auto::AUTO_CHECK_KIND,
        ),
        (
            "unit",
            vec![restart_other],
            |_| {},
            auto::AUTO_UNIT_NOT_IN_RESULT,
        ),
        (
            "hold",
            vec![],
            |x| x.host.held = vec!["openssl".into()],
            auto::AUTO_HOLD,
        ),
        (
            "new package",
            vec![],
            |x| {
                x.host.extra = Some(Change {
                    name: "libnew1".into(),
                    arch: "amd64".into(),
                    from: None,
                    to: Some("1".into()),
                    origin: None,
                    files: None,
                });
            },
            auto::AUTO_NEW_PACKAGE,
        ),
        (
            "data by binary",
            vec![],
            |x| {
                x.host
                    .installed
                    .push(("postgresql-16".into(), "16.1".into()));
                x.host.extra = Some(Change {
                    name: "postgresql-16".into(),
                    arch: "amd64".into(),
                    from: Some("16.1".into()),
                    to: Some("16.2".into()),
                    origin: None,
                    files: None,
                });
            },
            auto::AUTO_DATA_PACKAGE,
        ),
        (
            "data by source",
            vec![],
            |x| {
                gate(x, 99, &[("openssl", "postgresql-common")]);
            },
            auto::AUTO_DATA_PACKAGE,
        ),
        (
            "marked",
            vec![restart_ssh()],
            |x| x.cfg.unit_allow.push("ssh.service".into()),
            auto::AUTO_MARKED,
        ),
    ];
    for (what, steps, setup, want) in cases {
        let mut x = pl0(&k);
        x.host.pkg_units = vec![(
            "openssl".into(),
            vec!["nginx.service".into(), "ssh.service".into()],
        )];
        gate(&mut x, 99, &[]);
        submit(&mut x, &procedure("pp-1", steps)).unwrap();
        setup(&mut x);
        assert!(!x.auto_decide("pp-1").unwrap(), "{what}");
        assert_eq!(x.state("pp-1"), Some(State::Pending), "{what}");
        assert_eq!(not_eligible(&x).as_deref(), Some(want), "{what}");
    }
}

/// The planner listed the upgrade in `fixed_unverified`: never approved
/// automatically, still approvable by a person. The same procedure
/// without the list passes (`a_low_risk_security_update_is_applied_
/// without_a_person`): the list only ever keeps a procedure back.
#[test]
fn a_fixed_version_not_verified_keeps_it_for_a_person() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    let mut p = plan::parse(&procedure("pp-1", vec![])).unwrap();
    p.fixed_unverified = vec![1];
    submit(&mut x, &plan::canonical(&p).unwrap()).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(
        not_eligible(&x).as_deref(),
        Some(auto::AUTO_FIXED_UNVERIFIED)
    );
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
}

/// An installed version found only in the dpkg status is not a mark any
/// more, but automatic approval still does not pass it: its own code, the
/// package as the detail, and a person can approve with the plain
/// approval.
#[test]
fn a_version_only_in_the_dpkg_status_is_never_approved_automatically() {
    use origin::{FilesKind as F, OriginKind as K};
    assert_eq!(
        auto::AUTO_INSTALLED_NOT_IN_LISTS,
        "auto_installed_not_in_lists"
    );
    let k = Key::new(1);
    let mut x = pl0(&k);
    let calls = gate(&mut x, 99, &[]);
    x.host.origin = Some(origin_of(K::NotInRepository));
    x.host.files = Some(files_of(F::Unchanged));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x.auto_approval("pp-1").is_none());
    let n = x.auto_note("pp-1").unwrap();
    assert_eq!(
        (n.kind, n.code.as_str(), n.detail.as_deref()),
        (
            NoteKind::NotEligible,
            auto::AUTO_INSTALLED_NOT_IN_LISTS,
            Some("openssl")
        )
    );
    // Refused before the security gate is asked.
    assert_eq!(calls.get(), 0);
    assert!(x.run_next().is_none());
    // No mark: a person's plain approval is enough.
    let shown = x.show("pp-1").unwrap();
    assert!(!shown.marks.needs_second());
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    assert_eq!(run_done(&mut x).state, State::Done);

    // A dependency the update pulls in counts too.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    x.host.origin = Some(origin_of(K::Archive));
    x.host.installed.push(("libdep1".into(), "1.0".into()));
    x.host.extra = Some(Change {
        name: "libdep1".into(),
        arch: "amd64".into(),
        from: Some("1.0".into()),
        to: Some("1.1".into()),
        origin: Some(origin_of(K::NotInRepository)),
        files: None,
    });
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    let n = x.auto_note("pp-1").unwrap();
    assert_eq!(
        (n.code.as_str(), n.detail.as_deref()),
        (auto::AUTO_INSTALLED_NOT_IN_LISTS, Some("libdep1"))
    );

    // A marked procedure keeps the code of the mark.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    x.host.origin = Some(origin_of(K::NotInRepository));
    x.host.files = Some(files_of(F::Changed));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(not_eligible(&x).as_deref(), Some(auto::AUTO_MARKED));
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    x.host.origin = Some(origin_of(K::NotInRepository));
    x.host.pins_by_pattern = true;
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(not_eligible(&x).as_deref(), Some(auto::AUTO_MARKED));

    // The other kinds are decided as before.
    for (kind, want) in [
        (K::Archive, None),
        (K::SeenBefore, None),
        (K::OtherRepository, Some(auto::AUTO_MARKED)),
        (K::Unknown, Some(auto::AUTO_MARKED)),
    ] {
        let mut x = pl0(&k);
        gate(&mut x, 99, &[]);
        x.host.origin = Some(origin_of(kind));
        x.host.files = Some(files_of(F::Unchanged));
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        assert_eq!(x.auto_decide("pp-1").unwrap(), want.is_none(), "{kind:?}");
        assert_eq!(not_eligible(&x).as_deref(), want, "{kind:?}");
    }
}

/// An installed version that is found only in the dpkg status when the
/// run is about to start: the automatic approval is taken back, nothing
/// is applied.
#[test]
fn a_version_only_in_the_dpkg_status_before_step_0_is_not_applied() {
    use origin::{FilesKind as F, OriginKind as K};
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    x.host.origin = Some(origin_of(K::Archive));
    x.host.files = Some(files_of(F::Unchanged));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    x.host.origin = Some(origin_of(K::NotInRepository));
    let log = x.host.log.clone();
    let out = x.run_next().unwrap();
    assert_ne!(out.state, State::Done);
    assert_eq!(x.host.log, log, "no snapshot, nothing applied");
    assert_ne!(x.state("pp-1"), Some(State::Approved));
}

#[test]
fn an_auditor_mark_or_no_review_keeps_it_for_a_person() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit_marked(&mut x, &procedure("pp-1", vec![]), &[1]).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(not_eligible(&x).as_deref(), Some(auto::AUTO_MARKED));
}

#[test]
fn a_result_after_the_overdue_mark_waits_for_a_person() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    let calls = gate(&mut x, 99, &[]);
    let bytes = procedure("pp-1", vec![restart_nginx(), unit_active()]);
    x.submit(&bytes).unwrap();
    advance(&mut x, AUDIT_OVERDUE_SECS);
    assert_eq!(x.note_audit_overdue(), Ok(1));

    // The result comes late, with nothing marked: it is recorded, and the
    // procedure is not approved automatically.
    x.audit_result("pp-1", &plan::hash_bytes(&bytes), &reviewed(&[]))
        .unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x.auto_approval("pp-1").is_none());
    assert_eq!(not_eligible(&x).as_deref(), Some(auto::AUTO_AUDIT_OVERDUE));
    assert_eq!(saved_plan(&x, "pp-1")["auditor"]["outcome"], "reviewed");
    assert_eq!(
        saved_plan(&x, "pp-1")["audit_overdue_at"],
        "2026-11-21T04:30:00Z"
    );
    // Neither the transaction nor the gate was looked at for it.
    assert_eq!(calls.get(), 0);
    // Decided once: a later call changes nothing.
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));

    // A person sees the result and may approve it.
    x.show("pp-1").unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    assert!(x.auto_approval("pp-1").is_none());
}

#[test]
fn a_result_before_the_limit_is_decided_as_before() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    let bytes = procedure("pp-1", vec![restart_nginx(), unit_active()]);
    x.submit(&bytes).unwrap();
    advance(&mut x, AUDIT_OVERDUE_SECS - 1);
    assert_eq!(x.note_audit_overdue(), Ok(0));
    x.audit_result("pp-1", &plan::hash_bytes(&bytes), &reviewed(&[]))
        .unwrap();
    // Past the limit now, but the result is in: never marked.
    advance(&mut x, 60);
    assert_eq!(x.note_audit_overdue(), Ok(0));
    assert!(x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    assert_eq!(note(&x), None);
    assert_eq!(run_done(&mut x).state, State::Done);
}

#[test]
fn a_change_before_step_0_takes_it_back_to_a_person() {
    let k = Key::new(1);
    type Change = fn(&mut Executor<Fake>);
    let cases: Vec<(&str, Change, &str)> = vec![
        (
            "policy replaced",
            |x| {
                let mut p = policy();
                p.policy_sha256 =
                    "sha256:6666666666666666666666666666666666666666666666666666666666666666"
                        .into();
                x.host.auto_policy = Some(Ok(p));
            },
            auto::POLICY_CHANGED,
        ),
        (
            "stopped",
            |x| x.host.auto_policy = Some(Err(auto::AUTO_STOPPED)),
            auto::AUTO_STOPPED,
        ),
        (
            "level",
            |x| x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1),
            auto::NOT_PL0,
        ),
        (
            "manual rollback",
            |x| x.cfg.rollback_mode = RollbackMode::Manual,
            auto::AUTO_ROLLBACK_MANUAL,
        ),
        (
            "facts",
            |x| {
                gate(x, 1, &[]);
            },
            auto::AUTO_FACTS_CHANGED,
        ),
    ];
    for (what, change, want) in cases {
        let mut x = pl0(&k);
        gate(&mut x, 99, &[]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        assert!(x.auto_decide("pp-1").unwrap(), "{what}");
        change(&mut x);
        let log = x.host.log.clone();
        let out = x.run_next().unwrap();
        assert_eq!((out.state, out.reason), (State::Pending, None), "{what}");
        assert_eq!(x.host.log, log, "{what}: no snapshot, nothing applied");
        assert!(x.auto_approval("pp-1").is_none(), "{what}");
        assert_eq!(
            note(&x),
            Some((NoteKind::Withdrawn, want.to_string())),
            "{what}"
        );
        // Never automatic again; a person may approve it.
        x.host.auto_policy = Some(Ok(policy()));
        assert!(!x.auto_decide("pp-1").unwrap(), "{what}");
        assert!(x.run_next().is_none(), "{what}");
    }
}

#[test]
fn a_difference_after_the_apply_rolls_back() {
    let k = Key::new(1);
    // The gate's facts change after the check before step 0.
    let mut x = pl0(&k);
    gate(&mut x, 3, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    assert_eq!(
        x.plans[0].failure.as_deref(),
        Some(auto::AUTO_POST_CHECK_FAILED)
    );
    assert_eq!(
        x.auto_approval("pp-1").unwrap().post_check.as_deref(),
        Some(auto::POST_FACTS)
    );
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");

    // Another version installed than the transaction's.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    x.host.fail_on = Some("wrong_version");
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    let out = x.run_next().unwrap();
    assert_ne!(out.state, State::Verifying);
    assert_ne!(out.state, State::Done);
}

/// The polkit rules removed after the start, while nothing blocked: an
/// automatic decision looks at them again and keeps the procedure for a
/// person; and an automatically approved procedure does not start until
/// they are applied again, still approved.
#[test]
fn the_polkit_rules_are_looked_at_again_for_an_automatic_apply() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    let (answer, calls) = rules_check(&mut x, RulesReport::APPLIED);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    answer.set(NOT_APPLIED);
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(calls.get(), 2, "checked at the decision");
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(not_eligible(&x).as_deref(), Some(auto::AUTO_HOST_BLOCKED));
    assert_eq!(x.take_rules_change(), Some(NOT_APPLIED));

    // Fine at the decision, removed before the run.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    let (answer, calls) = rules_check(&mut x, RulesReport::APPLIED);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    answer.set(NOT_APPLIED);
    let log = x.host.log.clone();
    assert!(x.run_next().is_none());
    assert!(calls.get() >= 3, "checked just before the run");
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    assert!(x.auto_approval("pp-1").is_some());
    assert_eq!(x.host.log, log, "no snapshot, nothing applied");
    assert_eq!(x.warnings(), [POLKIT_RULES_NOT_APPLIED]);
    // Applied again: it runs.
    answer.set(RulesReport::APPLIED);
    assert_eq!(run_done(&mut x).state, State::Done);
}

/// With a policy in force, a diff-backup host is never approved
/// automatically: the method decides, whatever the file system.
/// A host whose machine-id changed since the first start: nothing is
/// approved automatically at the decision; a person's approval is as
/// before.
#[test]
fn a_host_that_looks_copied_is_never_approved_automatically() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    x.set_host_id_cloned(true);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(not_eligible(&x).as_deref(), Some(auto::AUTO_HOST_CLONED));
    assert_eq!(auto::AUTO_HOST_CLONED, "auto_host_cloned");
    assert!(x.run_next().is_none());
    // Decided once: not automatic later, even without the mark.
    x.set_host_id_cloned(false);
    assert!(!x.auto_decide("pp-1").unwrap());
    // A person may still approve it, on the marked host too.
    x.set_host_id_cloned(true);
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);

    // Without the mark the same host approves by itself.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    x.set_host_id_cloned(false);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
}

/// Before step 0: an automatic approval made before the host was marked
/// as a likely copy (the state a copy carries) is taken back, and
/// nothing is applied.
#[test]
fn an_automatic_approval_a_copy_carries_is_taken_back_before_step_0() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    x.set_host_id_cloned(true);
    let log = x.host.log.clone();
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Pending, None));
    assert_eq!(x.host.log, log, "no snapshot, nothing applied");
    assert!(x.auto_approval("pp-1").is_none());
    assert_eq!(
        note(&x),
        Some((NoteKind::Withdrawn, auto::AUTO_HOST_CLONED.to_string()))
    );
    // Never automatic again; a person may approve it.
    x.set_host_id_cloned(false);
    assert!(!x.auto_decide("pp-1").unwrap());
    assert!(x.run_next().is_none());
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
}

#[test]
fn a_diff_backup_host_is_never_approved_automatically() {
    let k = Key::new(1);
    for snapshot_available in [false, true] {
        let mut x = pl0(&k);
        gate(&mut x, 99, &[]);
        x.cfg.restore_backend = RestoreBackend::DiffBackup;
        x.stored_backend = RestoreBackend::DiffBackup;
        x.host.diff.snapshot_available = snapshot_available;
        submit(
            &mut x,
            &procedure("pp-1", vec![restart_nginx(), unit_active()]),
        )
        .unwrap();
        assert!(!x.auto_decide("pp-1").unwrap_or(false));
        assert_eq!(x.state("pp-1"), Some(State::Pending));
        assert!(x.auto_approval("pp-1").is_none());
    }
}

/// With `approval.mode = "auto-low-risk"`, a policy in force and a gate
/// that would pass, only a host declared `PL0` is approved
/// automatically: undeclared (treated as `PL2`), `PL1`, `PL2` and `PL3`
/// keep the procedure for a person with `not_pl0`, and nothing is
/// applied. The decision is refused before the security gate is asked.
#[test]
fn auto_approval_stays_pending_unless_declared_pl0() {
    let k = Key::new(1);
    // The same setup on `PL0` is approved: only the level differs below.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap(), "PL0 baseline");

    let cases = [
        ("not declared", Declaration::NotDeclared),
        ("PL1", Declaration::Declared(ProtectionLevel::Pl1)),
        ("PL2", Declaration::Declared(ProtectionLevel::Pl2)),
        ("PL3", Declaration::Declared(ProtectionLevel::Pl3)),
    ];
    for (what, level) in cases {
        // Submitted while the host was `PL0` (a procedure is refused at
        // submit with `protection_level_not_preview` on an undeclared,
        // `PL2` or `PL3` host), then the level changes before the
        // decision.
        let mut x = pl0(&k);
        let calls = gate(&mut x, 99, &[]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        x.cfg.protection_level = level;
        let log = x.host.log.clone();
        assert!(!x.auto_decide("pp-1").unwrap(), "{what}");
        assert_eq!(x.state("pp-1"), Some(State::Pending), "{what}");
        assert_eq!(not_eligible(&x).as_deref(), Some(auto::NOT_PL0), "{what}");
        assert!(x.auto_approval("pp-1").is_none(), "{what}");
        assert_eq!(calls.get(), 0, "{what}: refused before the gate");
        assert!(x.run_next().is_none(), "{what}");
        assert_eq!(x.state("pp-1"), Some(State::Pending), "{what}");
        assert_eq!(x.host.log, log, "{what}: no snapshot, nothing applied");
    }
}

/// Condition 1: an automatic procedure is never applied without the real
/// `.deb` files compared with the SHA-256 of the signed stanzas. Before
/// step 0 the package manager is asked to fetch them and a difference
/// takes the approval back (nothing taken, nothing applied); right
/// before the apply they are read again and a difference fails the run,
/// which rolls back. An approval whose packages carry no SHA-256 (as one
/// saved before it existed) never passes.
#[test]
fn the_real_deb_files_are_compared_before_the_apply() {
    let k = Key::new(1);
    // Another file in the cache from the first read: taken back.
    for (what, debs_ok, sha) in [("other file", 0, DEB), ("no sha256", u32::MAX, "")] {
        let mut x = pl0(&k);
        let (_, reads) = gate_with(&mut x, 99, &[], debs_ok, sha, None);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        assert!(x.auto_decide("pp-1").unwrap(), "{what}");
        let log = x.host.log.clone();
        let out = x.run_next().unwrap();
        assert_eq!((out.state, out.reason), (State::Pending, None), "{what}");
        assert_eq!(x.host.log, log, "{what}: no snapshot, nothing applied");
        assert!(x.host.diff.calls.contains(&"fetch".to_string()), "{what}");
        assert_eq!(reads.get(), 1, "{what}");
        assert_eq!(
            note(&x),
            Some((NoteKind::Withdrawn, auto::AUTO_DEB_UNVERIFIED.to_string())),
            "{what}"
        );
        assert!(x.auto_approval("pp-1").is_none(), "{what}");
    }

    // The right file before step 0, another one right before the apply:
    // the run fails before anything is applied, and rolls back.
    let mut x = pl0(&k);
    let (_, reads) = gate_with(&mut x, 99, &[], 1, DEB, None);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    assert_eq!(reads.get(), 2);
    assert_eq!(
        x.plans[0].failure.as_deref(),
        Some(auto::AUTO_DEB_UNVERIFIED)
    );
    assert!(
        !x.host.log.iter().any(|l| l.starts_with("apply")),
        "nothing applied: {:?}",
        x.host.log
    );
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
}

#[test]
fn check_debs_needs_the_same_package_size_and_sha256() {
    let p = AutoPackage {
        name: "openssl".into(),
        source: "openssl".into(),
        version: "3.0.13-0ubuntu3.5".into(),
        arch: "amd64".into(),
        sha256: DEB.into(),
        size: 1234,
        date: None,
    };
    let seen = |version: &str, arch: &str, sha: &str, size: u64| DebSeen {
        file: format!("openssl_{version}_{arch}.deb"),
        size,
        name: "openssl".into(),
        version: version.into(),
        arch: arch.into(),
        sha256: sha.into(),
    };
    let one = std::slice::from_ref(&p);
    let ok = seen("3.0.13-0ubuntu3.5", "amd64", DEB, 1234);
    assert!(auto::check_debs(one, std::slice::from_ref(&ok)).is_ok());
    // A file of another version is not this package's: ignored.
    let old = seen("3.0.13-0ubuntu3.4", "amd64", OTHER_DEB, 1234);
    assert!(auto::check_debs(one, &[old.clone(), ok.clone()]).is_ok());
    for bad in [
        vec![],
        vec![old],
        vec![seen("3.0.13-0ubuntu3.5", "amd64", OTHER_DEB, 1234)],
        vec![seen("3.0.13-0ubuntu3.5", "amd64", DEB, 1235)],
        vec![seen("3.0.13-0ubuntu3.5", "i386", DEB, 1234)],
        // Every file for the package must match, not only one of them.
        vec![
            ok.clone(),
            seen("3.0.13-0ubuntu3.5", "amd64", OTHER_DEB, 1234),
        ],
    ] {
        assert_eq!(
            auto::check_debs(one, &bad),
            Err(Refusal::at(auto::AUTO_DEB_UNVERIFIED, "openssl"))
        );
    }
    // No package, or a package without its stanza's SHA-256 or size.
    assert_eq!(
        auto::check_debs(&[], &[]),
        Err(Refusal::new(auto::AUTO_DEB_UNVERIFIED))
    );
    let mut none = p.clone();
    none.sha256 = String::new();
    assert!(auto::check_debs(&[none], &[seen("3.0.13-0ubuntu3.5", "amd64", "", 1234)]).is_err());
    let mut no_size = p.clone();
    no_size.size = 0;
    assert!(auto::check_debs(&[no_size], &[seen("3.0.13-0ubuntu3.5", "amd64", DEB, 0)]).is_err());
}

/// Condition 2: the source name the data list was matched with comes
/// from the gate's facts; after the apply dpkg's status must name the
/// same source, else the check after the apply fails with
/// `security_gate` and the run rolls back (automatic approval stops).
#[test]
fn another_source_in_dpkg_after_the_apply_rolls_back() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate_with(&mut x, 99, &[], u32::MAX, DEB, Some("openssl-forked"));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    assert_eq!(
        x.plans[0].failure.as_deref(),
        Some(auto::AUTO_POST_CHECK_FAILED)
    );
    assert_eq!(
        x.auto_approval("pp-1").unwrap().post_check.as_deref(),
        Some(auto::POST_FACTS)
    );
    assert!(x.host.log.iter().any(|l| l.starts_with("apply")));
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
}

/// A read of the cache that fails before step 0 takes the procedure back
/// to a person; a read of dpkg's status that fails after the apply rolls
/// back.
#[test]
fn a_read_of_the_gate_that_fails_is_a_refusal() {
    let k = Key::new(1);
    for (fails, state, code) in [
        ("debs", State::Pending, auto::AUTO_DEB_UNVERIFIED),
        ("installed", State::RolledBack, auto::POST_FACTS),
    ] {
        let mut x = pl0(&k);
        let calls = Rc::new(Cell::new(0));
        x.set_auto_gate(Box::new(Gate {
            calls,
            change_at: 99,
            sources: vec![],
            deb_reads: Rc::new(Cell::new(0)),
            debs_ok: u32::MAX,
            stanza_sha: DEB.into(),
            dpkg_source: None,
            fails,
        }));
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        assert!(x.auto_decide("pp-1").unwrap(), "{fails}");
        let out = x.run_next().unwrap();
        assert_eq!(out.state, state, "{fails}");
        if state == State::Pending {
            assert_eq!(
                note(&x),
                Some((NoteKind::Withdrawn, code.to_string())),
                "{fails}"
            );
        } else {
            assert_eq!(
                x.auto_approval("pp-1").unwrap().post_check.as_deref(),
                Some(code)
            );
            assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
        }
    }
}

/// A procedure approved automatically is kept like one a person
/// approved: a newer procedure for its package is refused, and the
/// approval and its record stay as they were.
#[test]
fn a_newer_procedure_does_not_replace_one_approved_automatically() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    let approval = x.auto_approval("pp-1").unwrap().clone();
    let (disk, mem) = (x.host.saved.clone(), x.save_bytes().unwrap());
    assert_eq!(
        x.submit(&procedure("pp-2", vec![restart_nginx()])),
        Err(no(crate::PACKAGE_IN_APPROVED_PLAN))
    );
    assert_eq!(x.host.saved, disk);
    assert_eq!(x.save_bytes().unwrap(), mem);
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    assert_eq!(x.state("pp-2"), None);
    assert_eq!(x.auto_approval("pp-1"), Some(&approval));
    assert_eq!(run_done(&mut x).state, State::Done);
}

/// Another plan decided between this plan's decision and its run does
/// not stop it: the check before the apply needs nothing of the other
/// plan's (the size is kept with the approval).
#[test]
fn another_plan_decided_in_between_changes_nothing() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    assert_eq!(x.auto_approval("pp-1").unwrap().packages[0].size, 1234);
    with_packages(&mut x, &["zlib1g"]);
    submit(
        &mut x,
        &procedure_for("pp-2", "zlib1g", vec![restart_nginx()]),
    )
    .unwrap();
    let _ = x.auto_decide("pp-2");
    let out = x.run_next().unwrap();
    assert_ne!(out.state, State::RolledBack);
    assert_ne!(out.state, State::Pending);
}

#[test]
fn check_installed_compares_version_and_source() {
    let p = AutoPackage {
        name: "openssl".into(),
        source: "openssl".into(),
        version: "2".into(),
        arch: "amd64".into(),
        sha256: DEB.into(),
        size: 1234,
        date: None,
    };
    let i = |version: &str, source: &str| Installed {
        name: "openssl".into(),
        arch: "amd64".into(),
        version: version.into(),
        source: source.into(),
    };
    let one = std::slice::from_ref(&p);
    assert_eq!(auto::check_installed(one, &[i("2", "openssl")]), Ok(()));
    assert_eq!(
        auto::check_installed(one, &[i("2", "other")]),
        Err(auto::POST_FACTS)
    );
    assert_eq!(
        auto::check_installed(one, &[i("1", "openssl")]),
        Err(auto::POST_VERSIONS)
    );
    assert_eq!(auto::check_installed(one, &[]), Err(auto::POST_VERSIONS));
}

/// The gate until one is installed refuses every read, and is not ready.
#[test]
fn not_yet_refuses_everything() {
    let mut g = auto::NotYet;
    assert!(!g.ready());
    assert!(g.debs(&[]).is_err());
    assert!(g.installed(&[]).is_err());
}

/// A gate whose roots are in place while `ready` holds, and refuses
/// with the keyring's code when they are not, as the real one does.
struct Roots(Rc<Cell<bool>>);

impl SecurityGate for Roots {
    fn check(&mut self, _res: &Resolution) -> Result<GateFacts, Refusal> {
        Err(Refusal::new(if self.0.get() {
            auto::AUTO_NOT_SECURITY_ORIGIN
        } else {
            auto::AUTO_KEYRING_UNSAFE
        }))
    }
    fn debs(&mut self, _packages: &[AutoPackage]) -> Result<Vec<DebSeen>, Refusal> {
        Err(Refusal::new(auto::AUTO_DEB_UNVERIFIED))
    }
    fn installed(&mut self, _packages: &[AutoPackage]) -> Result<Vec<Installed>, Refusal> {
        Err(Refusal::new(auto::AUTO_NOT_SECURITY_ORIGIN))
    }
    fn ready(&self) -> bool {
        self.0.get()
    }
}

/// The host is told the gate's readiness with every read of the policy,
/// the decision when a plan arrives included: the keyring gone since the
/// last reread for `status` shows as not ready at the decision, without
/// waiting for the next reread.
#[test]
fn the_host_is_told_the_gates_readiness_with_every_policy_read() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    let ready = Rc::new(Cell::new(true));
    x.set_auto_gate(Box::new(Roots(ready.clone())));
    // The reread for `status`.
    x.auto_refresh();
    assert_eq!(x.host.gate_seen, [true]);
    // The keyring removed; a plan arrives before the next reread.
    ready.set(false);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.host.gate_seen.last(), Some(&false));
    assert_eq!(not_eligible(&x).as_deref(), Some(auto::AUTO_KEYRING_UNSAFE));
}

/// An upgrade of a Debian kernel meta package (the planner offers one
/// only as a hand-off, when no installed image has a kernel fix) is a
/// boot part by its name: on a PL0 host with a policy in force and a gate
/// that passes everything, on each restore backend, it is stored as a
/// hand-off, never as a procedure waiting for approval, so automatic
/// approval never decides it, and the stage itself is refused by the
/// automatic approval's stage check.
#[test]
fn a_kernel_meta_upgrade_is_handed_off_and_never_approved_automatically() {
    for meta in pezate_pkgver::kernel::DEBIAN_META_IMAGES {
        assert_eq!(boot::name_class(meta), Some(boot::KERNEL), "{meta}");
        for backend in [RestoreBackend::Snapper, RestoreBackend::None] {
            let k = Key::new(1);
            let mut x = pl0(&k);
            let calls = gate(&mut x, 99, &[]);
            x.cfg.restore_backend = backend;
            x.cfg.package_allow.push(meta.to_string());
            x.host.installed.push((meta.to_string(), "99.1".into()));
            let step = Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: meta.to_string(),
                from: "99.1".into(),
                to: Some("99.2".into()),
                cves: vec![],
            });
            let bytes = procedure("pp-1", vec![step]);
            let got = x.submit_from(&bytes, &[], None).unwrap();
            assert_eq!(got.stage, Some(ho::Stage::HandOff), "{meta}");
            assert!(
                got.reasons.iter().any(|r| r == ho::OUTSIDE_RESTORE_SCOPE),
                "{meta}: {:?}",
                got.reasons
            );
            assert_eq!(
                auto::check_stage(got.stage).unwrap_err().code,
                auto::AUTO_IRREVERSIBLE_APPLY
            );
            assert_eq!(x.state("pp-1"), None, "never waits for approval");
            assert!(!matches!(x.auto_decide("pp-1"), Ok(true)), "{meta}");
            assert!(x.auto_approval("pp-1").is_none());
            assert_eq!(note(&x), None);
            assert_eq!(calls.get(), 0, "the gate is never asked");
            assert!(x.host.log.is_empty(), "{:?}", x.host.log);
        }
    }
}

/// A judge that says every package holds no data, and counts how often
/// it was asked.
struct NoData(Rc<Cell<u32>>);

impl DataJudge for NoData {
    fn judge(&mut self, packages: &[DataSubject]) -> Vec<Rule> {
        self.0.set(self.0.get() + 1);
        vec![Rule::NoState; packages.len()]
    }
}

/// The transaction of `procedure("pp-1", ..)` and a passing gate's facts
/// for it.
fn openssl_facts() -> (Resolution, GateFacts) {
    let res = Resolution {
        changes: vec![Change {
            name: "openssl".into(),
            arch: "amd64".into(),
            from: Some("3.0.13-0ubuntu3.4".into()),
            to: Some("3.0.13-0ubuntu3.5".into()),
            origin: None,
            files: None,
        }],
        pins_by_pattern: false,
    };
    let facts = GateFacts {
        packages: vec![AutoPackage {
            name: "openssl".into(),
            source: "openssl".into(),
            version: "3.0.13-0ubuntu3.5".into(),
            arch: "amd64".into(),
            sha256: DEB.into(),
            size: 1234,
            date: None,
        }],
        facts_sha256: "sha256:facts".into(),
        native_arch: "amd64".into(),
        homedir_leftovers: 0,
    };
    (res, facts)
}

/// On a host not declared `PL0`, with the judge the executor starts
/// with, every package is "cannot tell" (`not_ready`) and the procedure
/// waits for a person, whatever else would pass. The judgement of the
/// decision is kept with the procedure; the one before step 0 is made
/// again and refuses the same way.
#[test]
fn above_pl0_the_default_judge_keeps_every_procedure_for_a_person() {
    let k = Key::new(1);
    let (res, facts) = openssl_facts();
    for level in [
        Declaration::NotDeclared,
        Declaration::Declared(ProtectionLevel::Pl1),
        Declaration::Declared(ProtectionLevel::Pl2),
        Declaration::Declared(ProtectionLevel::Pl3),
    ] {
        let mut x = pl0(&k);
        gate(&mut x, 99, &[]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        x.cfg.protection_level = level;
        assert!(x.data_verdicts("pp-1").is_none());
        assert_eq!(
            x.auto_data("pp-1", &res, &facts, When::Decide),
            Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "openssl")),
            "{level:?}"
        );
        let v = x.data_verdicts("pp-1").unwrap().clone();
        assert_eq!(v.rules, DATA_RULES);
        assert_eq!(v.at, When::Decide);
        assert_eq!(
            v.packages,
            [PackageVerdict::new("openssl", "amd64", Rule::NotReady)]
        );
        assert_eq!(v.packages[0].verdict, Verdict::Unknown);
        // Before step 0 it is judged again; what the decision kept stays.
        assert_eq!(
            x.auto_data("pp-1", &res, &facts, When::BeforeRun),
            Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "openssl")),
            "{level:?}"
        );
        assert_eq!(x.data_verdicts("pp-1"), Some(&v));
        // The decision itself still stops at the level, before any of
        // this, and nothing is approved.
        assert!(!x.auto_decide("pp-1").unwrap());
        assert_eq!(not_eligible(&x).as_deref(), Some(auto::NOT_PL0));
        assert_eq!(x.state("pp-1"), Some(State::Pending));
    }
}

/// Only a judge installed by code changes the answer: one that finds no
/// data lets the transaction go on to the other conditions, and each
/// call asks it again.
#[test]
fn above_pl0_an_installed_judge_is_asked_each_time() {
    let k = Key::new(1);
    let (res, facts) = openssl_facts();
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1);
    let asked = Rc::new(Cell::new(0));
    x.set_data_judge(Box::new(NoData(asked.clone())));
    assert_eq!(x.auto_data("pp-1", &res, &facts, When::Decide), Ok(()));
    assert_eq!(x.auto_data("pp-1", &res, &facts, When::BeforeRun), Ok(()));
    assert_eq!(asked.get(), 2);
    assert_eq!(
        x.data_verdicts("pp-1").unwrap().packages,
        [PackageVerdict::new("openssl", "amd64", Rule::NoState)]
    );
    // Not approved for that: the level still decides.
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(not_eligible(&x).as_deref(), Some(auto::NOT_PL0));
}

/// The executor starts with the stand-in, which cannot tell; a judge
/// installed by code can.
#[test]
fn the_executor_tells_whether_a_judge_is_installed() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    assert!(!x.data_judge_ready());
    x.set_data_judge(Box::new(NoData(Rc::new(Cell::new(0)))));
    assert!(x.data_judge_ready());
    x.set_data_judge(Box::new(crate::data_judge::NotReady));
    assert!(!x.data_judge_ready());
}

/// Above `PL0` the judge is asked last, and only for a transaction that
/// passed every condition before it: a package on hold, a mark, a
/// restarted unit the packages do not ship, a gate that refuses or a
/// source on the fixed list of names never make it read anything.
#[test]
fn above_pl0_the_judge_is_asked_only_after_every_other_condition() {
    let k = Key::new(1);
    type Change = fn(&mut Executor<Fake>, &mut Resolution, &mut Packages);
    let cases: Vec<(&str, Change, Option<&str>)> = vec![
        ("all pass", |_, _, _| {}, None),
        (
            "a package on hold",
            |_, _, p| p.held.push("openssl".into()),
            Some(auto::AUTO_HOLD),
        ),
        (
            "pinned by pattern",
            |_, r, _| r.pins_by_pattern = true,
            Some(auto::AUTO_MARKED),
        ),
        (
            "a unit the packages do not ship",
            |x, _, _| x.host.pkg_units.clear(),
            Some(auto::AUTO_UNIT_NOT_IN_RESULT),
        ),
        (
            "the gate refuses",
            |x, _, _| x.set_auto_gate(Box::new(auto::NotYet)),
            Some(auto::AUTO_NOT_SECURITY_ORIGIN),
        ),
        (
            "a source on the fixed list of names",
            |x, _, _| {
                gate(x, 99, &[("openssl", "postgresql-16")]);
            },
            Some(auto::AUTO_DATA_PACKAGE),
        ),
    ];
    for (what, change, want) in cases {
        let mut x = pl0(&k);
        gate(&mut x, 99, &[]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        assert!(x.auto_decide("pp-1").unwrap(), "{what}");
        let e = x.plans[0].clone();
        let a = e.auto.clone().unwrap();
        let mut res = x.resolve_unchanged("pp-1", &e.proc).unwrap().unwrap();
        let mut pkgs = x.host.packages().unwrap();
        // The host is now declared above PL0, with a judge that counts.
        x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1);
        let asked = Rc::new(Cell::new(0));
        x.set_data_judge(Box::new(NoData(asked.clone())));
        change(&mut x, &mut res, &mut pkgs);
        let got = x.auto_before_run_transaction(&e, &a, Some(&res), &pkgs);
        match want {
            None => {
                assert_eq!(got, Ok(()), "{what}");
                assert_eq!(asked.get(), 1, "{what}");
            }
            Some(code) => {
                assert_eq!(got, Err(code), "{what}");
                assert_eq!(asked.get(), 0, "{what}: the judge was asked");
            }
        }
    }
}

/// On a `PL0` host nothing changes: the judge is never asked, through
/// the decision, the checks before step 0 and the run; nothing of a
/// judgement is kept or saved; and the fixed list of names decides as
/// before.
#[test]
fn on_pl0_the_judge_is_never_asked_and_nothing_is_kept() {
    let k = Key::new(1);
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    let asked = Rc::new(Cell::new(0));
    x.set_data_judge(Box::new(NoData(asked.clone())));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    assert!(x.data_verdicts("pp-1").is_none());
    assert_eq!(x.auto_approval("pp-1").unwrap().data_rules, None);
    assert_eq!(run_done(&mut x).state, State::Done);
    assert_eq!(asked.get(), 0);
    let saved = String::from_utf8(x.host.saved.clone()).unwrap();
    assert!(!saved.contains("data_verdicts") && !saved.contains("data_rules"));
    assert!(saved.contains("policy_sha256"), "the approval is saved");

    // With the judge the executor starts with, the same procedure is
    // approved as before too.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    assert!(x.data_verdicts("pp-1").is_none());

    // A name of the fixed list still waits with its own code, although
    // the judge would have said "no data".
    let mut x = pl0(&k);
    gate(&mut x, 99, &[("openssl", "postgresql-16")]);
    let asked = Rc::new(Cell::new(0));
    x.set_data_judge(Box::new(NoData(asked.clone())));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(not_eligible(&x).as_deref(), Some(auto::AUTO_DATA_PACKAGE));
    assert_eq!(asked.get(), 0);
    assert!(x.data_verdicts("pp-1").is_none());
}

/// The code every check gives a host not declared `PL0`. One place, so
/// that a change of the code is one line here.
const LEVEL_REFUSAL: &str = auto::NOT_PL0;

/// Every declaration other than `PL0`, a value that is not a level
/// included.
fn not_pl0_declarations() -> [(&'static str, Declaration); 5] {
    [
        ("not declared", Declaration::NotDeclared),
        ("invalid", Declaration::Invalid),
        ("PL1", Declaration::Declared(ProtectionLevel::Pl1)),
        ("PL2", Declaration::Declared(ProtectionLevel::Pl2)),
        ("PL3", Declaration::Declared(ProtectionLevel::Pl3)),
    ]
}

/// The configuration on disk as loaded at start (same hash), declaring
/// `level`.
fn reread_declaring(x: &mut Executor<Fake>, level: Declaration) {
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
            protection_level: level,
        })
    }));
}

/// On a host declared `PL1`, with everything else that automatic
/// approval asks for in place (a policy in force, a restore method that
/// restores everything, automatic rollback, nothing counted today, a
/// gate that passes and a judge that finds no data), nothing is approved
/// automatically: not at the decision, not before step 0 with an
/// approval made while the host was `PL0`, and not when the file on disk
/// declares `PL1` at the last read before the run. Each refuses with the
/// level's code; nothing is taken or applied, and neither the gate nor
/// the judge is asked. The same setups on `PL0` pass.
#[test]
fn protect_1_is_never_approved_automatically_whatever_else_passes() {
    let k = Key::new(1);
    let pl1 = Declaration::Declared(ProtectionLevel::Pl1);

    // The decision.
    let mut x = pl0(&k);
    assert_eq!(x.cfg.restore_backend, crate::RestoreBackend::Snapper);
    assert_eq!(x.cfg.rollback_mode, RollbackMode::Auto);
    let calls = gate(&mut x, 99, &[]);
    let asked = Rc::new(Cell::new(0));
    x.set_data_judge(Box::new(NoData(asked.clone())));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    x.cfg.protection_level = pl1;
    let log = x.host.log.clone();
    assert!(!x.auto_decide("pp-1").unwrap());
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(not_eligible(&x).as_deref(), Some(LEVEL_REFUSAL));
    assert!(x.auto_approval("pp-1").is_none());
    assert!(x.run_next().is_none());
    assert_eq!(x.host.log, log, "no snapshot, nothing applied");
    assert_eq!((calls.get(), asked.get()), (0, 0));
    // The pair: the same host on PL0 is approved.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    x.set_data_judge(Box::new(NoData(Rc::new(Cell::new(0)))));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());

    // Before step 0, with an approval made on PL0.
    let mut x = pl0(&k);
    let calls = gate(&mut x, 99, &[]);
    let asked = Rc::new(Cell::new(0));
    x.set_data_judge(Box::new(NoData(asked.clone())));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    let a = x.auto_approval("pp-1").unwrap().clone();
    assert_eq!(x.auto_before_run(&a), Ok(()), "the pair on PL0");
    // An approval that names another level is refused on either host.
    let mut claims_pl1 = a.clone();
    claims_pl1.protection_level = "PL1".into();
    assert_eq!(x.auto_before_run(&claims_pl1), Err(LEVEL_REFUSAL));
    x.cfg.protection_level = pl1;
    assert_eq!(x.auto_before_run(&a), Err(LEVEL_REFUSAL));
    assert_eq!(x.auto_before_run(&claims_pl1), Err(LEVEL_REFUSAL));
    let calls_before = calls.get();
    let log = x.host.log.clone();
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Pending, None));
    assert_eq!(x.host.log, log, "no snapshot, nothing applied");
    assert!(x.auto_approval("pp-1").is_none());
    assert_eq!(
        note(&x),
        Some((NoteKind::Withdrawn, LEVEL_REFUSAL.to_string()))
    );
    assert_eq!(calls.get(), calls_before, "the gate was not asked again");
    assert_eq!(asked.get(), 0);

    // The last read of the file before the run: in memory PL0, on disk
    // PL1 (the same bytes as loaded, so only the declaration differs).
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    let asked = Rc::new(Cell::new(0));
    x.set_data_judge(Box::new(NoData(asked.clone())));
    reread_declaring(&mut x, pl1);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    let log = x.host.log.clone();
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Pending, None));
    assert_eq!(x.host.log, log, "no snapshot, nothing applied");
    assert_eq!(
        note(&x),
        Some((NoteKind::Withdrawn, LEVEL_REFUSAL.to_string()))
    );
    assert_eq!(asked.get(), 0);
    // The pair: the file on disk declaring PL0 runs to the end.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    reread_declaring(&mut x, Declaration::Declared(ProtectionLevel::Pl0));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    assert_eq!(run_done(&mut x).state, State::Done);
}

/// Every declaration but `PL0`, a value that is not a level included,
/// is refused with the level's code at the decision and again before
/// step 0; only `PL0` passes either.
#[test]
fn every_declaration_but_pl0_is_refused_at_each_check() {
    let k = Key::new(1);
    for (what, level) in not_pl0_declarations() {
        let mut x = pl0(&k);
        let calls = gate(&mut x, 99, &[]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        x.cfg.protection_level = level;
        assert!(!x.auto_decide("pp-1").unwrap(), "{what}");
        assert_eq!(not_eligible(&x).as_deref(), Some(LEVEL_REFUSAL), "{what}");
        assert_eq!(calls.get(), 0, "{what}");

        let mut x = pl0(&k);
        gate(&mut x, 99, &[]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        assert!(x.auto_decide("pp-1").unwrap(), "{what}");
        let a = x.auto_approval("pp-1").unwrap().clone();
        assert_eq!(x.auto_before_run(&a), Ok(()), "{what}: PL0");
        x.cfg.protection_level = level;
        assert_eq!(x.auto_before_run(&a), Err(LEVEL_REFUSAL), "{what}");
        // An approval written with the declaration's own code is
        // refused too.
        let mut named = a.clone();
        named.protection_level = level.code().to_string();
        x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl0);
        assert_eq!(x.auto_before_run(&named), Err(LEVEL_REFUSAL), "{what}");
    }
}

/// Only code installs a judge: a procedure, a policy in force, another
/// level, another restore method or rollback mode leave the stand-in,
/// and it answers "cannot tell" for every package.
#[test]
fn nothing_but_code_installs_a_judge() {
    let k = Key::new(1);
    let (res, facts) = openssl_facts();
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1);
    x.cfg.restore_backend = crate::RestoreBackend::DiffBackup;
    x.cfg.rollback_mode = RollbackMode::Manual;
    assert!(!x.data_judge_ready());
    assert_eq!(
        x.auto_data("pp-1", &res, &facts, When::Decide),
        Err(Refusal::at(auto::AUTO_DATA_UNKNOWN, "openssl"))
    );
    assert_eq!(
        x.data_verdicts("pp-1").unwrap().packages,
        [PackageVerdict::new("openssl", "amd64", Rule::NotReady)]
    );
}

/// A judge that gives the rules of `answers` in turn, one call after the
/// other (the last one stays), for every package.
struct InTurn {
    answers: Vec<Rule>,
    calls: Rc<Cell<usize>>,
}

impl DataJudge for InTurn {
    fn judge(&mut self, packages: &[DataSubject]) -> Vec<Rule> {
        let n = self.calls.get();
        self.calls.set(n + 1);
        let rule = self.answers[n.min(self.answers.len() - 1)];
        vec![rule; packages.len()]
    }
}

/// Above `PL0` the judge is asked again before step 0, and only that
/// answer counts: "no data" at the decision does not carry over to a
/// later answer that the package holds data or cannot be told, and a
/// judgement kept with the procedure that was rewritten to say "no
/// data" is not read in place of a new one.
#[test]
fn a_judgement_before_step_0_is_made_again_and_alone_counts() {
    let k = Key::new(1);
    let cases = [
        (Rule::ServiceAccount, Err(auto::AUTO_DATA_PACKAGE)),
        (Rule::Unreadable, Err(auto::AUTO_DATA_UNKNOWN)),
        (Rule::NotReady, Err(auto::AUTO_DATA_UNKNOWN)),
        (Rule::StaticDir, Ok(())),
    ];
    for (later, want) in cases {
        let what = later.code();
        let mut x = pl0(&k);
        gate(&mut x, 99, &[]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        assert!(x.auto_decide("pp-1").unwrap(), "{what}");
        let (_, facts) = openssl_facts();
        let res = x
            .resolve_unchanged("pp-1", &x.plans[0].proc.clone())
            .unwrap()
            .unwrap();
        let pkgs = x.host.packages().unwrap();
        x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1);
        let calls = Rc::new(Cell::new(0));
        x.set_data_judge(Box::new(InTurn {
            answers: vec![Rule::NoState, later],
            calls: calls.clone(),
        }));
        // The decision's judgement: no data, kept with the procedure.
        assert_eq!(
            x.auto_data("pp-1", &res, &facts, When::Decide),
            Ok(()),
            "{what}"
        );
        let kept = x.data_verdicts("pp-1").unwrap().clone();
        assert_eq!(kept.packages[0].code, Rule::NoState, "{what}");
        // Before step 0 the judge is asked again.
        let e = x.plans[0].clone();
        let a = e.auto.clone().unwrap();
        assert_eq!(
            x.auto_before_run_transaction(&e, &a, Some(&res), &pkgs),
            want,
            "{what}"
        );
        assert_eq!(calls.get(), 2, "{what}");
        // What the decision kept is not overwritten by that read.
        assert_eq!(x.data_verdicts("pp-1"), Some(&kept), "{what}");
    }

    // A judgement kept with the procedure, rewritten to "no data", is
    // not read in place of a new one.
    let mut x = pl0(&k);
    gate(&mut x, 99, &[]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert!(x.auto_decide("pp-1").unwrap());
    let res = x
        .resolve_unchanged("pp-1", &x.plans[0].proc.clone())
        .unwrap()
        .unwrap();
    let pkgs = x.host.packages().unwrap();
    x.cfg.protection_level = Declaration::Declared(ProtectionLevel::Pl1);
    x.plans[0].data_verdicts = Some(DataVerdicts {
        rules: DATA_RULES.into(),
        at: When::Decide,
        packages: vec![PackageVerdict::new("openssl", "amd64", Rule::NoState)],
        incomplete: false,
    });
    let e = x.plans[0].clone();
    let a = e.auto.clone().unwrap();
    assert_eq!(
        x.auto_before_run_transaction(&e, &a, Some(&res), &pkgs),
        Err(auto::AUTO_DATA_UNKNOWN)
    );
}

/// Above `PL0` the shape of the procedure and of the transaction refuse
/// with the same codes as on `PL0`, each before the judge is asked: a
/// new package, a removal, a held package, a step other than a snapshot,
/// an upgrade, a restart or a check (a file, a unit stop, a package hold
/// step; a script step, which is marked), an irreversible apply or a hand-off, a restart
/// of a unit the packages do not ship, a restart of a protected unit
/// they do ship, and a check of a kind outside the closed list. The same
/// procedure without the change passes and asks the judge once.
#[test]
fn above_pl0_each_shape_outside_the_automatic_one_refuses_before_the_judge() {
    let k = Key::new(1);
    type Edit = fn(&mut Executor<Fake>, &mut Entry, &mut Resolution, &mut Packages);
    let cases: Vec<(&str, Edit, Option<&str>)> = vec![
        ("all pass", |_, _, _, _| {}, None),
        (
            "a new package",
            |_, _, r, _| {
                r.changes.push(Change {
                    name: "libdemo1".into(),
                    arch: "amd64".into(),
                    from: None,
                    to: Some("1.0-1".into()),
                    origin: None,
                    files: None,
                });
            },
            Some(auto::AUTO_NEW_PACKAGE),
        ),
        (
            "a removal",
            |_, _, r, _| r.changes[0].to = None,
            Some(auto::AUTO_REMOVAL),
        ),
        (
            "a package on hold",
            |_, _, _, p| p.held.push("openssl".into()),
            Some(auto::AUTO_HOLD),
        ),
        (
            "a file step",
            |_, e, _, _| {
                e.proc.steps.push(Step::File(plan::FileStep {
                    path: "/etc/demo-tool/demo.conf".into(),
                    before_sha256: None,
                    content: "placeholder\n".into(),
                }));
            },
            Some(auto::AUTO_STEP_NOT_ALLOWED),
        ),
        (
            "a unit stop",
            |_, e, _, _| {
                e.proc.steps.push(Step::Unit(UnitStep {
                    action: UnitAction::Stop,
                    name: "nginx.service".into(),
                }));
            },
            Some(auto::AUTO_STEP_NOT_ALLOWED),
        ),
        (
            "a package hold step",
            |_, e, _, _| {
                e.proc.steps.push(Step::Package(PackageStep {
                    action: PackageAction::Hold,
                    name: "openssl".into(),
                    from: "3.0.13-0ubuntu3.1".into(),
                    to: None,
                    cves: vec![],
                }));
            },
            Some(auto::AUTO_STEP_NOT_ALLOWED),
        ),
        (
            "a script step",
            |_, e, _, _| {
                e.proc.steps.push(Step::LevelB(plan::ScriptStep {
                    canon_version: "1".into(),
                    canon_sha256: "0".repeat(64),
                    canon_bytes: 1,
                    human_sha256: "0".repeat(64),
                    human_bytes: 1,
                    data: vec![],
                }));
            },
            // The executor marks a script step, and a mark refuses
            // first.
            Some(auto::AUTO_MARKED),
        ),
        (
            "an irreversible apply",
            |_, e, _, _| e.stage = Some(pezate_ipc::Stage::ApplyIrreversible),
            Some(auto::AUTO_IRREVERSIBLE_APPLY),
        ),
        (
            "a hand-off",
            |_, e, _, _| e.stage = Some(pezate_ipc::Stage::HandOff),
            Some(auto::AUTO_IRREVERSIBLE_APPLY),
        ),
        (
            "a unit the packages do not ship",
            |x, _, _, _| x.host.pkg_units.clear(),
            Some(auto::AUTO_UNIT_NOT_IN_RESULT),
        ),
        (
            "a protected unit the packages ship",
            |x, e, _, _| {
                x.host.pkg_units = vec![(
                    "openssl".into(),
                    vec!["nginx.service".into(), "ssh.service".into()],
                )];
                x.cfg.unit_allow.push("ssh.service".into());
                e.proc.steps.push(restart_ssh());
            },
            Some(auto::AUTO_MARKED),
        ),
        (
            "a check of another kind",
            |_, e, _, _| {
                e.proc.steps.push(Step::Check(CheckStep {
                    kind: plan::CheckKind::UnitInactive,
                    name: Some("nginx.service".into()),
                    port: None,
                    url: None,
                    expect: None,
                    profile: None,
                }));
            },
            Some(auto::AUTO_CHECK_KIND),
        ),
    ];
    for level in [
        Declaration::Declared(ProtectionLevel::Pl0),
        Declaration::Declared(ProtectionLevel::Pl1),
    ] {
        for (what, change, want) in &cases {
            let mut x = pl0(&k);
            gate(&mut x, 99, &[]);
            submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
            assert!(x.auto_decide("pp-1").unwrap(), "{what}");
            let mut e = x.plans[0].clone();
            let a = e.auto.clone().unwrap();
            let mut res = x.resolve_unchanged("pp-1", &e.proc).unwrap().unwrap();
            let mut pkgs = x.host.packages().unwrap();
            x.cfg.protection_level = level;
            let asked = Rc::new(Cell::new(0));
            x.set_data_judge(Box::new(NoData(asked.clone())));
            change(&mut x, &mut e, &mut res, &mut pkgs);
            let got = x.auto_before_run_transaction(&e, &a, Some(&res), &pkgs);
            let judged = u32::from(level != Declaration::Declared(ProtectionLevel::Pl0));
            match want {
                None => {
                    assert_eq!(got, Ok(()), "{level:?} {what}");
                    assert_eq!(asked.get(), judged, "{level:?} {what}");
                }
                Some(code) => {
                    assert_eq!(got, Err(*code), "{level:?} {what}");
                    assert_eq!(asked.get(), 0, "{level:?} {what}: the judge was asked");
                }
            }
        }
    }
}

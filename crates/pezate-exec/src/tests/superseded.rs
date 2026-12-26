// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A newer procedure for the same package: the waiting one it replaces
//! becomes `superseded`; one a person approved or is reviewing stays and
//! the newer one is refused; the executor decides it alone, in one save.

use super::*;

/// The packages these tests name, all installed at `1.0-1`.
const PKGS: [&str; 4] = ["openssl", "libssl3", "zlib1g", "curl"];

/// A procedure upgrading `pkgs` from `1.0-1` to `1.0-2`, valid for six
/// days, with `extra` after them.
fn plan_of(id: &str, pkgs: &[&str], extra: Vec<Step>) -> Vec<u8> {
    let mut p = plan::parse(&procedure(id, extra)).unwrap();
    p.steps.retain(|s| !matches!(s, Step::Package(_)));
    for (i, n) in pkgs.iter().enumerate() {
        p.steps.insert(
            1 + i,
            Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: (*n).into(),
                from: "1.0-1".into(),
                to: Some("1.0-2".into()),
                cves: vec![],
            }),
        );
    }
    p.expires_at = "2026-11-27T03:00:00Z".into();
    plan::canonical(&p).unwrap()
}

/// An executor that allows [`PKGS`] and finds them installed.
fn host(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.package_allow = PKGS.map(String::from).to_vec();
    x.host.installed = PKGS.map(|n| (n.to_string(), "1.0-1".to_string())).to_vec();
    x
}

fn entry<'a>(x: &'a Executor<Fake>, id: &str) -> &'a Entry {
    x.plans.iter().find(|e| e.proc.plan_id == id).unwrap()
}

/// The saved state on the fake disk.
fn on_disk(x: &Executor<Fake>) -> serde_json::Value {
    serde_json::from_slice(&x.host.saved).unwrap()
}

/// The state of `id` in the saved state on the fake disk.
fn disk_state(x: &Executor<Fake>, id: &str) -> Option<String> {
    on_disk(x)["plans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["proc"]["plan_id"] == id)
        .map(|p| p["state"].as_str().unwrap().to_string())
}

#[test]
fn the_limit_and_the_codes_are_the_fixed_values() {
    assert_eq!(MAX_SUPERSEDED_PER_DAY, 8);
    assert_eq!(PLAN_SUPERSEDED, "plan_superseded");
    assert_eq!(PACKAGE_IN_APPROVED_PLAN, "package_in_approved_plan");
    assert_eq!(PACKAGE_IN_REVIEWED_PLAN, "package_in_reviewed_plan");
    assert_eq!(TOO_MANY_SUPERSEDED, "too_many_superseded");
    assert_eq!(STATE_VERSION, 4);
    assert_eq!(
        serde_json::to_value(State::Superseded).unwrap(),
        serde_json::json!("superseded")
    );
}

#[test]
fn a_newer_procedure_supersedes_the_waiting_ones_that_share_a_package() {
    let k = Key::new(1);
    let mut x = host(&k);
    submit(&mut x, &plan_of("pp-1", &["openssl"], vec![])).unwrap();
    // Another package: nothing is replaced.
    submit(&mut x, &plan_of("pp-2", &["zlib1g", "curl"], vec![])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x.superseded_times.is_empty());
    // One name shared with each: both are replaced, whole, in the save
    // that accepts the new one.
    let saves = x.host.first_states.len();
    let new = plan_of("pp-3", &["openssl", "zlib1g"], vec![]);
    x.submit(&new).unwrap();
    assert_eq!(x.host.first_states.len(), saves + 1, "one save");
    for old in ["pp-1", "pp-2"] {
        assert_eq!(x.state(old), Some(State::Superseded), "{old}");
        assert_eq!(disk_state(&x, old).as_deref(), Some("superseded"));
        assert_eq!(x.superseded_by(old), Some("pp-3"));
        let by = entry(&x, old).superseded_by.clone().unwrap();
        assert_eq!(by.plan_id, "pp-3");
        assert_eq!(by.plan_hash, plan::hash_bytes(&new));
        assert_eq!(by.at, x.host.now);
        assert_eq!(by.overlap, 1);
        assert!(!by.was_shown);
    }
    assert_eq!(x.state("pp-3"), Some(State::Pending));
    assert_eq!(disk_state(&x, "pp-3").as_deref(), Some("pending"));
    assert_eq!(x.supersedes("pp-3"), ["pp-1", "pp-2"]);
    assert_eq!(x.superseded_by("pp-3"), None);
    assert_eq!(x.superseded_times.len(), 2);
    assert_eq!(x.superseded_count(), 2);
    // Saved and read back: still superseded, the count kept.
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::Superseded));
    assert_eq!(y.superseded_by("pp-2"), Some("pp-3"));
    assert_eq!(y.supersedes("pp-3"), ["pp-1", "pp-2"]);
    assert_eq!(y.superseded_count(), 2);
    // The new one is shown as replacing them, and can be approved.
    x.audit_result("pp-3", &plan::hash_bytes(&new), &reviewed(&[]))
        .unwrap();
    assert_eq!(x.show("pp-3").unwrap().supersedes, ["pp-1", "pp-2"]);
    assert_eq!(approve1(&mut x, "pp-3", &k).unwrap(), State::Approved);
    assert_eq!(run_done(&mut x).state, State::Done);
    assert_eq!(x.host.log.iter().filter(|l| *l == "snapshot").count(), 1);
}

#[test]
fn a_chain_keeps_each_link_as_it_was_made() {
    let k = Key::new(1);
    let mut x = host(&k);
    for id in ["pp-1", "pp-2", "pp-3"] {
        x.submit(&plan_of(id, &["openssl"], vec![])).unwrap();
    }
    assert_eq!(x.superseded_by("pp-1"), Some("pp-2"));
    assert_eq!(x.superseded_by("pp-2"), Some("pp-3"));
    assert_eq!(x.supersedes("pp-3"), ["pp-2"]);
    assert_eq!(x.state("pp-3"), Some(State::Pending));
}

/// A procedure with these package step names, not validated: only for
/// [`Executor::replaced_by`].
fn named(id: &str, names: &[&str]) -> Procedure {
    let mut p = plan::parse(&plan_of(id, &[], vec![])).unwrap();
    for n in names {
        p.steps.push(Step::Package(PackageStep {
            action: PackageAction::Upgrade,
            name: (*n).into(),
            from: "1".into(),
            to: Some("2".into()),
            cves: vec![],
        }));
    }
    p
}

#[test]
fn the_overlap_is_the_exact_name_of_a_package_step() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.submit(&plan_of("pp-1", &["openssl", "libssl3"], vec![]))
        .unwrap();
    let now = x.host.now.clone();
    // Byte for byte: another case, a space, an architecture suffix or a
    // longer name is another name.
    for other in [
        "OpenSSL",
        "openssl ",
        " openssl",
        "openssl:amd64",
        "openssl3",
        "libssl",
    ] {
        assert_eq!(
            x.replaced_by(&named("pp-n", &[other]), &now),
            Ok(Vec::new()),
            "{other:?}"
        );
    }
    // One name of two, and both.
    assert_eq!(
        x.replaced_by(&named("pp-n", &["curl", "libssl3"]), &now),
        Ok(vec![(0, 1)])
    );
    assert_eq!(
        x.replaced_by(&named("pp-n", &["libssl3", "openssl"]), &now),
        Ok(vec![(0, 2)])
    );
    // The action and the versions are not looked at.
    let mut p = named("pp-n", &["openssl"]);
    if let Some(Step::Package(s)) = p.steps.last_mut() {
        s.action = PackageAction::Hold;
        s.from = "9".into();
    }
    assert_eq!(x.replaced_by(&p, &now), Ok(vec![(0, 1)]));
    // Nothing above changed anything.
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x.superseded_times.is_empty());
}

#[test]
fn procedures_without_package_steps_replace_nothing_and_are_not_replaced() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.submit(&plan_of("pp-u1", &[], vec![restart_nginx()]))
        .unwrap();
    x.submit(&plan_of("pp-u2", &[], vec![restart_nginx()]))
        .unwrap();
    x.submit(&plan_of("pp-p", &["openssl"], vec![restart_nginx()]))
        .unwrap();
    x.submit(&plan_of("pp-u3", &[], vec![restart_nginx()]))
        .unwrap();
    for id in ["pp-u1", "pp-u2", "pp-p", "pp-u3"] {
        assert_eq!(x.state(id), Some(State::Pending), "{id}");
        assert!(x.supersedes(id).is_empty());
    }
    assert!(x.superseded_times.is_empty());
}

#[test]
fn the_planner_cannot_say_which_procedure_to_replace() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.submit(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    x.submit(&plan_of("pp-2", &["zlib1g"], vec![])).unwrap();
    // A field naming a procedure to replace is not part of a procedure:
    // the whole submission is refused, and nothing is replaced.
    for field in ["supersedes", "superseded_by", "replaces"] {
        let mut v: serde_json::Value =
            serde_json::from_slice(&plan_of("pp-3", &["curl"], vec![])).unwrap();
        v[field] = serde_json::json!(["pp-1", "pp-2"]);
        let bytes = serde_json::to_vec(&v).unwrap();
        assert!(x.submit(&bytes).is_err(), "{field}");
        assert_eq!(x.state("pp-3"), None);
    }
    // Without one, only the executor's own comparison counts: the
    // procedure names neither, and what shares a package is replaced.
    x.submit(&plan_of("pp-3", &["zlib1g"], vec![])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(x.state("pp-2"), Some(State::Superseded));
    assert_eq!(x.supersedes("pp-3"), ["pp-2"]);
}

#[test]
fn a_procedure_waiting_for_the_second_stage_is_kept_and_the_new_one_refused() {
    let k = Key::new(1);
    let mut x = host(&k);
    // The auditor marks step 1: stage 1 signed, stage 2 still to come.
    submit_marked(&mut x, &plan_of("pp-1", &["openssl"], vec![]), &[1]).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::AwaitingSecond);
    let (disk, mem) = (x.host.saved.clone(), x.save_bytes().unwrap());
    let stage1 = entry(&x, "pp-1").stage1.clone().unwrap();
    assert_eq!(
        x.submit(&plan_of("pp-2", &["openssl", "curl"], vec![])),
        Err(no(PACKAGE_IN_APPROVED_PLAN))
    );
    // Nothing changed, on disk or in memory: the state, the signed
    // record and its signature are byte for byte the same.
    assert_eq!(x.host.saved, disk);
    assert_eq!(x.save_bytes().unwrap(), mem);
    assert_eq!(x.state("pp-1"), Some(State::AwaitingSecond));
    assert_eq!(entry(&x, "pp-1").stage1.clone().unwrap(), stage1);
    assert_eq!(x.state("pp-2"), None);
    assert!(x.superseded_times.is_empty());
    // The first signature still counts: the second stage completes it.
    let second = x.show_second("pp-1").unwrap();
    let sig = k.sign(second.stage2.as_bytes());
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig),
        Ok(State::Approved)
    );
}

#[test]
fn an_approved_procedure_is_kept_and_the_new_one_refused() {
    let k = Key::new(1);
    let mut x = host(&k);
    submit(&mut x, &plan_of("pp-1", &["openssl"], vec![])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    let (disk, mem) = (x.host.saved.clone(), x.save_bytes().unwrap());
    assert_eq!(
        x.submit(&plan_of("pp-2", &["openssl"], vec![])),
        Err(no(PACKAGE_IN_APPROVED_PLAN))
    );
    assert_eq!(x.host.saved, disk);
    assert_eq!(x.save_bytes().unwrap(), mem);
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    assert_eq!(x.state("pp-2"), None);
    // Another package is still accepted, and the approved one runs.
    x.submit(&plan_of("pp-3", &["zlib1g"], vec![])).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
    assert_eq!(x.state("pp-1"), Some(State::Done));
    // Once it has ended it holds nothing back.
    x.host.installed = PKGS.map(|n| (n.to_string(), "1.0-1".to_string())).to_vec();
    x.submit(&plan_of("pp-4", &["openssl"], vec![])).unwrap();
    assert_eq!(x.state("pp-4"), Some(State::Pending));
    assert_eq!(x.state("pp-1"), Some(State::Done));
}

#[test]
fn a_procedure_past_approval_is_left_as_it_is() {
    let k = Key::new(1);
    let mut x = host(&k);
    submit(&mut x, &plan_of("pp-1", &["openssl"], vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    // As before this rule: the new one is accepted and waits; the one
    // being checked is not touched.
    x.submit(&plan_of("pp-2", &["openssl"], vec![])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Verifying));
    assert_eq!(x.state("pp-2"), Some(State::Pending));
    assert!(x.supersedes("pp-2").is_empty());
    assert!(x.superseded_times.is_empty());
}

#[test]
fn a_procedure_under_review_is_kept_and_the_new_one_refused() {
    let k = Key::new(1);
    let mut x = host(&k);
    submit(&mut x, &plan_of("pp-1", &["openssl"], vec![])).unwrap();
    // A person looks at it: the record issued can be signed.
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    assert_eq!(x.held_for_review(), None);
    let (disk, mem) = (x.host.saved.clone(), x.save_bytes().unwrap());
    assert_eq!(
        x.submit(&plan_of("pp-2", &["openssl"], vec![])),
        Err(no(PACKAGE_IN_REVIEWED_PLAN))
    );
    assert_eq!(x.host.saved, disk);
    assert_eq!(x.save_bytes().unwrap(), mem);
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(x.state("pp-2"), None);
    assert!(x.superseded_times.is_empty());
    // `status` names the procedure that holds the new one back.
    assert_eq!(x.held_for_review(), Some("pp-1"));
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN));
    // Still refused later within the hour of the `show`: the signature
    // the person made is not voided by a submit.
    advance(&mut x, 1800);
    assert_eq!(
        x.submit(&plan_of("pp-2", &["openssl"], vec![])),
        Err(no(PACKAGE_IN_REVIEWED_PLAN))
    );
    assert_eq!(
        x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Ok(State::Approved)
    );
    // Approved: the warning ends, and the refusal is the other one.
    assert_eq!(x.held_for_review(), None);
    assert!(!x
        .warnings()
        .contains(&pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN));
    assert_eq!(
        x.submit(&plan_of("pp-2", &["openssl"], vec![])),
        Err(no(PACKAGE_IN_APPROVED_PLAN))
    );
}

#[test]
fn a_record_no_longer_in_force_does_not_keep_the_procedure() {
    let k = Key::new(1);
    let mut x = host(&k);
    // Valid for a day only; the new one for six.
    let mut p = plan::parse(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    p.expires_at = "2026-11-22T03:00:00Z".into();
    submit(&mut x, &plan::canonical(&p).unwrap()).unwrap();
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    assert_eq!(
        x.submit(&plan_of("pp-2", &["openssl"], vec![])),
        Err(no(PACKAGE_IN_REVIEWED_PLAN))
    );
    assert_eq!(x.held_for_review(), Some("pp-1"));
    // Past the record's `not_after` no signature over it is accepted any
    // more: the procedure, still listed as waiting, is replaced, and the
    // record is dropped.
    advance(&mut x, DAY_SECS as u64);
    assert_eq!(x.held_for_review(), None);
    x.submit(&plan_of("pp-2", &["openssl"], vec![])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Superseded));
    let e = entry(&x, "pp-1");
    assert!(e.superseded_by.as_ref().unwrap().was_shown);
    assert!(e.issued.is_none() && e.issued_at.is_none() && e.issued_boot.is_none());
    assert_eq!(
        x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Err(no(PLAN_SUPERSEDED))
    );
}

#[test]
fn record_in_force_errs_on_the_side_of_the_person_reviewing() {
    let k = Key::new(1);
    let mut x = host(&k);
    submit(&mut x, &plan_of("pp-1", &["openssl"], vec![])).unwrap();
    let now = x.host.now.clone();
    // Never shown: no record.
    assert!(!record_in_force(entry(&x, "pp-1"), &now));
    x.show("pp-1").unwrap();
    assert!(record_in_force(entry(&x, "pp-1"), &now));
    // A `not_after` that cannot be read counts as in force.
    let mut e = entry(&x, "pp-1").clone();
    e.issued.as_mut().unwrap().not_after = "soon".into();
    assert!(record_in_force(&e, &now));
    // At and after the procedure's expiry: not in force, whatever the
    // record says.
    let mut e = entry(&x, "pp-1").clone();
    e.issued.as_mut().unwrap().not_after = "soon".into();
    e.issued_at = None;
    assert!(record_in_force(&e, "2026-11-27T02:59:59Z"));
    assert!(!record_in_force(&e, "2026-11-27T03:00:00Z"));
    assert!(!record_in_force(&e, "2026-11-28T00:00:00Z"));
}

/// The hold of a review ends at the earlier of one hour after the record
/// was issued and the record's `not_after`, to the second.
#[test]
fn the_hold_of_a_review_ends_at_the_earlier_of_an_hour_and_not_after() {
    assert_eq!(crate::REVIEW_HOLD_SECS, 3600);
    let k = Key::new(1);
    let mut x = host(&k);
    submit(&mut x, &plan_of("pp-1", &["openssl"], vec![])).unwrap();
    x.show("pp-1").unwrap();
    let at = pezate_ipc::utc::parse(&x.host.now).unwrap();
    let t = |secs: i64| pezate_ipc::utc::format(at + secs);
    let shown = entry(&x, "pp-1").clone();
    assert_eq!(shown.issued_at.as_deref(), Some(x.host.now.as_str()));
    // The record can be signed for longer than the hour: the hour ends
    // the hold.
    let mut e = shown.clone();
    e.issued.as_mut().unwrap().not_after = t(DAY_SECS);
    assert!(record_in_force(&e, &t(0)));
    assert!(record_in_force(&e, &t(3599)));
    assert!(!record_in_force(&e, &t(3600)));
    assert!(!record_in_force(&e, &t(3601)));
    // The record ends before the hour: its `not_after` ends the hold.
    e.issued.as_mut().unwrap().not_after = t(600);
    assert!(record_in_force(&e, &t(599)));
    assert!(!record_in_force(&e, &t(600)));
    // The two at the same second.
    e.issued.as_mut().unwrap().not_after = t(3600);
    assert!(record_in_force(&e, &t(3599)));
    assert!(!record_in_force(&e, &t(3600)));
    // One of the two times cannot be read: the other ends the hold.
    e.issued.as_mut().unwrap().not_after = "soon".into();
    assert!(record_in_force(&e, &t(3599)));
    assert!(!record_in_force(&e, &t(3600)));
    let mut e = shown.clone();
    e.issued.as_mut().unwrap().not_after = t(DAY_SECS);
    e.issued_at = None;
    assert!(record_in_force(&e, &t(DAY_SECS - 1)));
    assert!(!record_in_force(&e, &t(DAY_SECS)));
}

/// One second before the hour the newer procedure is refused; at the
/// hour it replaces the shown one, whose record no longer approves it.
#[test]
fn a_shown_procedure_is_replaced_once_the_hour_is_over() {
    let k = Key::new(1);
    let mut x = host(&k);
    submit(&mut x, &plan_of("pp-1", &["openssl"], vec![])).unwrap();
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    let newer = plan_of("pp-2", &["openssl"], vec![]);
    advance(&mut x, 3599);
    assert_eq!(x.submit(&newer), Err(no(PACKAGE_IN_REVIEWED_PLAN)));
    assert_eq!(x.held_for_review(), Some("pp-1"));
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN));
    advance(&mut x, 1);
    // The warning ends with the hold, before the next submit.
    assert_eq!(x.held_for_review(), None);
    assert!(!x
        .warnings()
        .contains(&pezate_ipc::warning::PACKAGE_IN_REVIEWED_PLAN));
    x.submit(&newer).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Superseded));
    assert_eq!(x.state("pp-2"), Some(State::Pending));
    assert!(entry(&x, "pp-1").superseded_by.as_ref().unwrap().was_shown);
    assert!(entry(&x, "pp-1").issued.is_none());
    assert_eq!(
        x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Err(no(PLAN_SUPERSEDED))
    );
}

/// An approval whose time limit has passed lets nothing run any more, so
/// it holds no newer procedure back; the overlap check itself leaves it
/// as it is.
#[test]
fn an_approval_past_its_time_limit_holds_nothing_back() {
    let k = Key::new(1);
    for second_stage in [false, true] {
        let mut x = host(&k);
        // Valid for a day only.
        let mut p = plan::parse(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
        p.expires_at = "2026-11-22T03:00:00Z".into();
        let old = plan::canonical(&p).unwrap();
        let want = if second_stage {
            submit_marked(&mut x, &old, &[1]).unwrap();
            State::AwaitingSecond
        } else {
            submit(&mut x, &old).unwrap();
            State::Approved
        };
        assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), want);
        let newer = plan_of("pp-2", &["openssl"], vec![]);
        // One second before the limit: refused, as always.
        x.host.now = "2026-11-22T02:59:59Z".into();
        assert_eq!(x.submit(&newer), Err(no(PACKAGE_IN_APPROVED_PLAN)));
        // At the limit the check passes it over and changes nothing in
        // it.
        x.host.now = "2026-11-22T03:00:00Z".into();
        let before = serde_json::to_value(entry(&x, "pp-1")).unwrap();
        let now = x.host.now.clone();
        let parsed = plan::parse(&newer).unwrap();
        assert_eq!(x.replaced_by(&parsed, &now), Ok(Vec::new()));
        assert_eq!(serde_json::to_value(entry(&x, "pp-1")).unwrap(), before);
        assert_eq!(x.state("pp-1"), Some(want));
        // The newer one is accepted; the old one is not `superseded`.
        x.submit(&newer).unwrap();
        assert_eq!(x.state("pp-2"), Some(State::Pending));
        assert_ne!(x.state("pp-1"), Some(State::Superseded));
        assert!(entry(&x, "pp-1").superseded_by.is_none());
        assert!(x.superseded_times.is_empty());
        assert!(entry(&x, "pp-2").supersedes.is_empty());
        // And the old one cannot run.
        assert!(x.run_next().is_none_or(|o| o.state != State::Done));
        assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    }
}

/// A superseded procedure never started: judged by its state alone it
/// did not run, like the other states before a run.
#[test]
fn a_superseded_procedure_counts_as_one_that_never_ran() {
    use State as S;
    let never = [
        S::Pending,
        S::AwaitingSecond,
        S::Approved,
        S::Rejected,
        S::Expired,
        S::Superseded,
    ];
    for s in never {
        assert!(!crate::may_have_run(s), "{s:?}");
    }
    for s in [
        S::Running,
        S::Verifying,
        S::RollingBack,
        S::AwaitingReboot,
        S::NeedsAttention,
        S::Done,
        S::Invalid,
        S::RolledBack,
    ] {
        assert!(crate::may_have_run(s), "{s:?}");
    }
    // In the saved state: replaced, without an apply number.
    let k = Key::new(1);
    let mut x = host(&k);
    x.submit(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    x.submit(&plan_of("pp-2", &["openssl"], vec![])).unwrap();
    let e = entry(&x, "pp-1");
    assert_eq!((e.state, e.applied_seq), (S::Superseded, None));
    assert!(!crate::may_have_run(e.state));
}

#[test]
fn a_refused_submission_changes_nothing() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.cfg.max_pending = 2;
    x.submit(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    x.submit(&plan_of("pp-2", &["zlib1g"], vec![])).unwrap();
    let (disk, mem) = (x.host.saved.clone(), x.save_bytes().unwrap());
    // The queue is full for a procedure that replaces nothing.
    assert_eq!(
        x.submit(&plan_of("pp-3", &["curl"], vec![])),
        Err(no("too_many_pending"))
    );
    assert_eq!(
        (&x.host.saved, x.save_bytes().unwrap()),
        (&disk, mem.clone())
    );
    // No room in the saved state for the new one: the one it would have
    // replaced is back as it was, and so is the count.
    let room = x.plans_room;
    x.plans_room = 16;
    assert_eq!(
        x.submit(&plan_of("pp-3", &["openssl"], vec![])),
        Err(no(PLANS_STATE_TOO_LARGE))
    );
    x.plans_room = room;
    assert_eq!((&x.host.saved, x.save_bytes().unwrap()), (&disk, mem));
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(entry(&x, "pp-1").superseded_by.is_none());
    assert!(x.superseded_times.is_empty());
    // The ones being replaced make room in the queue: one that replaces
    // a waiting one is accepted with the queue full.
    x.submit(&plan_of("pp-3", &["openssl"], vec![])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Superseded));
    assert_eq!(x.state("pp-3"), Some(State::Pending));
}

#[test]
fn a_save_that_fails_leaves_the_disk_without_either_change() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.submit(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    let disk = x.host.saved.clone();
    x.host.crash_after_persists = Some(0);
    assert_eq!(
        x.submit(&plan_of("pp-2", &["openssl"], vec![])),
        Err(no("persist_failed"))
    );
    // One save holds both changes, so the disk has neither: read back,
    // the old one still waits and the new one does not exist.
    assert_eq!(x.host.saved, disk);
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &disk).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::Pending));
    assert_eq!(y.state("pp-2"), None);
    assert_eq!(y.superseded_count(), 0);
}

#[test]
fn at_most_eight_are_replaced_in_a_day() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.submit(&plan_of("pp-0", &["openssl"], vec![])).unwrap();
    for i in 1..=MAX_SUPERSEDED_PER_DAY {
        assert!(!x
            .warnings()
            .contains(&pezate_ipc::warning::TOO_MANY_SUPERSEDED));
        x.submit(&plan_of(&format!("pp-{i}"), &["openssl"], vec![]))
            .unwrap();
        assert_eq!(x.state(&format!("pp-{}", i - 1)), Some(State::Superseded));
        advance(&mut x, 60);
    }
    assert_eq!(x.superseded_count(), 8);
    assert!(x
        .warnings()
        .contains(&pezate_ipc::warning::TOO_MANY_SUPERSEDED));
    // The next one is refused: the waiting one stays, and nothing else
    // changed.
    let last = plan_of("pp-8", &["openssl"], vec![]);
    let (disk, mem) = (x.host.saved.clone(), x.save_bytes().unwrap());
    assert_eq!(
        x.submit(&plan_of("pp-9", &["openssl"], vec![])),
        Err(no(TOO_MANY_SUPERSEDED))
    );
    assert_eq!((&x.host.saved, x.save_bytes().unwrap()), (&disk, mem));
    assert_eq!(x.state("pp-8"), Some(State::Pending));
    assert_eq!(x.state("pp-9"), None);
    // A procedure that replaces nothing is not held by the limit.
    x.submit(&plan_of("pp-z", &["zlib1g"], vec![])).unwrap();
    // The waiting one can still be approved.
    x.audit_result("pp-8", &plan::hash_bytes(&last), &reviewed(&[]))
        .unwrap();
    // Setting the clock back does not empty the count.
    let now = x.host.now.clone();
    x.host.now = "2026-11-21T03:30:00Z".into();
    assert_eq!(x.superseded_count(), 8);
    assert_eq!(
        x.submit(&plan_of("pp-9", &["openssl"], vec![])),
        Err(no(TOO_MANY_SUPERSEDED))
    );
    x.host.now = now;
    // Nor does a restart.
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    y.host.now.clone_from(&x.host.now);
    y.host.installed.clone_from(&x.host.installed);
    assert_eq!(
        y.submit(&plan_of("pp-9", &["openssl"], vec![])),
        Err(no(TOO_MANY_SUPERSEDED))
    );
    assert_eq!(approve1(&mut x, "pp-8", &k).unwrap(), State::Approved);
    assert_eq!(run_done(&mut x).state, State::Done);
    // 24 hours after the first replacement, one leaves the window.
    x.host.installed = PKGS.map(|n| (n.to_string(), "1.0-1".to_string())).to_vec();
    x.submit(&plan_of("pp-a", &["openssl"], vec![])).unwrap();
    advance(&mut x, DAY_SECS as u64);
    assert!(x.superseded_count() < 8);
    x.submit(&plan_of("pp-b", &["openssl"], vec![])).unwrap();
    assert_eq!(x.state("pp-a"), Some(State::Superseded));
}

#[test]
fn a_submission_that_would_pass_the_limit_replaces_none() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.superseded_times = vec![x.host.now.clone(); MAX_SUPERSEDED_PER_DAY - 1];
    x.submit(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    x.submit(&plan_of("pp-2", &["zlib1g"], vec![])).unwrap();
    // Two at once would make nine: neither is replaced.
    assert_eq!(
        x.submit(&plan_of("pp-3", &["openssl", "zlib1g"], vec![])),
        Err(no(TOO_MANY_SUPERSEDED))
    );
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert_eq!(x.state("pp-2"), Some(State::Pending));
    // One is the eighth.
    x.submit(&plan_of("pp-3", &["openssl"], vec![])).unwrap();
    assert_eq!(x.superseded_count(), 8);
}

#[test]
fn a_time_that_is_not_a_time_refuses_the_state() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.submit(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    x.submit(&plan_of("pp-2", &["openssl"], vec![])).unwrap();
    let mut v = on_disk(&x);
    assert_eq!(v["superseded_times"].as_array().unwrap().len(), 1);
    v["superseded_times"][0] = "yesterday".into();
    let bytes = serde_json::to_vec(&v).unwrap();
    assert_eq!(
        Executor::restore(x.cfg.clone(), Fake::new(), &bytes).err(),
        Some(no("bad_state"))
    );
}

fn rb_sign(k: &Key, msg: &[u8]) -> Vec<u8> {
    k.0.sign(pezate_approval::ROLLBACK_NAMESPACE, HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

#[test]
fn every_request_about_a_superseded_procedure_is_refused() {
    let k = Key::new(1);
    let mut x = host(&k);
    let old = plan_of("pp-1", &["openssl"], vec![]);
    x.submit(&old).unwrap();
    let new = plan_of("pp-2", &["openssl"], vec![]);
    submit(&mut x, &new).unwrap();
    let hash = plan::hash_bytes(&old);
    let sig = k.sign(b"anything");
    let refused = Err(no(PLAN_SUPERSEDED));
    let disk = x.host.saved.clone();
    assert_eq!(x.show("pp-1").map(|_| ()), refused);
    assert_eq!(x.approve("pp-1", &hash, None, &sig).map(|_| ()), refused);
    assert_eq!(x.show_second("pp-1").map(|_| ()), refused);
    assert_eq!(
        x.approve_dangerous("pp-1", &hash, &sig).map(|_| ()),
        refused
    );
    assert_eq!(x.audit_fetch("pp-1").map(|_| ()), refused);
    assert_eq!(x.audit_result("pp-1", &hash, &reviewed(&[])), refused);
    assert_eq!(x.reject("pp-1"), refused);
    assert_eq!(x.show_rollback("pp-1").map(|_| ()), refused);
    assert_eq!(
        x.rollback_manual("pp-1", false, &rb_sign(&k, b"anything"))
            .map(|_| ()),
        refused
    );
    assert_eq!(
        x.show_keep("pp-1", pezate_approval::keep::PERSON_REASONS[0])
            .map(|_| ()),
        refused
    );
    assert_eq!(x.keep_as_is("pp-1", &sig).map(|_| ()), refused);
    assert_eq!(x.hand_off("pp-1").map(|_| ()), refused);
    // Automatic approval does not look at it, and nothing runs it.
    assert_eq!(x.auto_decide("pp-1"), Ok(false));
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-1"), Some(State::Superseded));
    assert_eq!(x.host.saved, disk, "no refusal saved anything");
    assert!(x.host.log.is_empty(), "nothing ran");
    // The newer one is not touched by any of it.
    assert_eq!(approve1(&mut x, "pp-2", &k).unwrap(), State::Approved);
}

#[test]
fn a_signature_over_the_old_record_does_not_approve_the_new_procedure() {
    let k = Key::new(1);
    let mut x = host(&k);
    // The old one, shown and signed, valid for a day.
    let mut p = plan::parse(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    p.expires_at = "2026-11-22T03:00:00Z".into();
    submit(&mut x, &plan::canonical(&p).unwrap()).unwrap();
    let old = x.show("pp-1").unwrap();
    let old_sig = k.sign(old.record.as_bytes());
    advance(&mut x, DAY_SECS as u64);
    // The new one: the same steps under another id.
    let new = plan_of("pp-2", &["openssl"], vec![]);
    submit(&mut x, &new).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Superseded));
    // Before any `show` of the new one there is no record to sign.
    assert_eq!(
        x.approve(
            "pp-2",
            &plan::hash_bytes(&new),
            old.txn_hash.as_deref(),
            &old_sig
        ),
        Err(no("not_shown"))
    );
    // With the old hash: not this procedure.
    assert_eq!(
        x.approve("pp-2", &old.plan_hash, old.txn_hash.as_deref(), &old_sig),
        Err(no("plan_hash_mismatch"))
    );
    // After a `show` the record is the new one's: the old signature is
    // over other bytes, and is refused.
    let shown = x.show("pp-2").unwrap();
    assert_ne!(shown.record, old.record);
    assert_ne!(shown.plan_hash, old.plan_hash);
    let r = x.approve(
        "pp-2",
        &shown.plan_hash,
        shown.txn_hash.as_deref(),
        &old_sig,
    );
    assert!(r.is_err(), "{r:?}");
    assert_eq!(x.state("pp-2"), Some(State::Pending));
    assert!(entry(&x, "pp-2").stage1.is_none());
    // Nor does it approve the old one.
    assert_eq!(
        x.approve("pp-1", &old.plan_hash, old.txn_hash.as_deref(), &old_sig),
        Err(no(PLAN_SUPERSEDED))
    );
    // A signature over the new record does.
    let sig = k.sign(shown.record.as_bytes());
    assert_eq!(
        x.approve("pp-2", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Ok(State::Approved)
    );
}

#[test]
fn a_hand_off_replaces_nothing_and_is_not_replaced() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.host.outside = vec!["/srv/".into()];
    let file = || {
        Step::File(FileStep {
            path: "/srv/app.conf".into(),
            before_sha256: None,
            content: "x".into(),
        })
    };
    x.submit(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    // A procedure for the same package that becomes a hand-off: the
    // waiting one stays.
    handed_off(&mut x, &plan_of("pp-h", &["openssl"], vec![file()]));
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    assert!(x.superseded_times.is_empty());
    // A stored hand-off is not replaced by a new procedure to approve,
    // which replaces the waiting one only.
    x.submit(&plan_of("pp-2", &["openssl"], vec![])).unwrap();
    assert_eq!(x.hand_off_state("pp-h"), Some(HandOffState::Stored));
    assert_eq!(x.state("pp-1"), Some(State::Superseded));
    assert_eq!(x.supersedes("pp-2"), ["pp-1"]);
    // Nor by another hand-off.
    handed_off(&mut x, &plan_of("pp-h2", &["openssl"], vec![file()]));
    assert_eq!(x.hand_off_state("pp-h"), Some(HandOffState::Stored));
    assert_eq!(x.state("pp-2"), Some(State::Pending));
}

#[test]
fn a_state_of_the_version_before_loads_with_every_procedure_as_it_was() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.submit(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    x.submit(&plan_of("pp-2", &["zlib1g"], vec![])).unwrap();
    // As an executor of version 3 could have saved it: two procedures
    // waiting with the same package, and none of the new fields.
    let mut v = on_disk(&x);
    v["v"] = 3.into();
    let steps = v["plans"][1]["proc"]["steps"].as_array_mut().unwrap();
    for s in steps.iter_mut() {
        if s["name"] == "zlib1g" {
            s["name"] = "openssl".into();
        }
    }
    assert!(v.get("superseded_times").is_none());
    let old = serde_json::to_vec(&v).unwrap();
    // Read strictly, version 3 is not this version.
    assert_eq!(
        Executor::restore(x.cfg.clone(), Fake::new(), &old).err(),
        Some(no("bad_state_version"))
    );
    // Upgraded, it is version 4 with nothing else changed, and nothing
    // waiting is replaced at the start.
    let up = upgrade_hand_offs(&old).unwrap();
    let w: serde_json::Value = serde_json::from_slice(&up).unwrap();
    assert_eq!(w["v"], 4);
    v["v"] = 4.into();
    assert_eq!(w, v);
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &up).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::Pending));
    assert_eq!(y.state("pp-2"), Some(State::Pending));
    assert_eq!(on_disk(&y)["v"], 4);
    assert_eq!(disk_state(&y, "pp-1").as_deref(), Some("pending"));
    assert_eq!(disk_state(&y, "pp-2").as_deref(), Some("pending"));
    // A version 4 state is given back as it is; a newer one is refused.
    assert_eq!(upgrade_hand_offs(&up).unwrap(), up);
    v["v"] = 5.into();
    let newer = serde_json::to_vec(&v).unwrap();
    assert_eq!(upgrade_hand_offs(&newer), Err(no("bad_state_version")));
    assert_eq!(
        Executor::restore(x.cfg.clone(), Fake::new(), &newer).err(),
        Some(no("bad_state_version"))
    );
}

#[test]
fn a_superseded_procedure_leaves_like_any_ended_one() {
    let k = Key::new(1);
    let mut x = host(&k);
    x.submit(&plan_of("pp-1", &["openssl"], vec![])).unwrap();
    x.submit(&plan_of("pp-2", &["openssl"], vec![])).unwrap();
    assert!(crate::prune::ended(State::Superseded));
    // It stays in the save that replaced it, and for seven days after.
    assert_eq!(disk_state(&x, "pp-1").as_deref(), Some("superseded"));
    advance(&mut x, 5 * DAY_SECS as u64);
    x.submit(&plan_of("pp-3", &["zlib1g"], vec![])).unwrap();
    assert_eq!(x.state("pp-1"), Some(State::Superseded));
    advance(&mut x, 3 * DAY_SECS as u64);
    let now = pezate_ipc::utc::parse(&x.host.now).unwrap();
    let mut p = plan::parse(&plan_of("pp-4", &["curl"], vec![])).unwrap();
    p.created_at = pezate_ipc::utc::format(now - 60);
    p.expires_at = pezate_ipc::utc::format(now + DAY_SECS);
    x.submit(&plan::canonical(&p).unwrap()).unwrap();
    assert_eq!(x.state("pp-1"), None);
    assert_eq!(disk_state(&x, "pp-1"), None);
}

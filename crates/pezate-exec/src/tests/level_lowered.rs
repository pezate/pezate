// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The protection level going down under waiting procedures: at a start
//! with a lower effective level than the previous start, or with no
//! previous level known, every `approved`, `awaiting_second` and
//! `pending` procedure becomes `invalid` with `protection_level_lowered`
//! and is counted by state. Each procedure also records the level it was
//! accepted under: one recorded higher than the level in force (or with
//! none recorded) becomes `invalid` at any start and is refused at V2
//! before the snapshot, whatever an earlier start saved. A raised level
//! and the same level change nothing; applied and ended procedures are
//! never touched.

use super::*;

const PL0: Declaration = Declaration::Declared(ProtectionLevel::Pl0);
const PL1: Declaration = Declaration::Declared(ProtectionLevel::Pl1);
const PL2: Declaration = Declaration::Declared(ProtectionLevel::Pl2);
const PL3: Declaration = Declaration::Declared(ProtectionLevel::Pl3);

/// A PL1 host with two procedures ended (`rolled_back` and `done`), one
/// `approved`, one `awaiting_second`, and two `pending`,
/// the first of them shown. Returns it with the record shown for pp-5
/// and a signature over it.
fn host_with_every_state(k: &Key) -> (Executor<Fake>, Shown, Vec<u8>) {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.cfg.protection_level = PL1;
    // A package for each: a newer procedure for the package of one that
    // waits or is approved would replace it or be refused.
    with_packages(
        &mut x,
        &["zlib1g", "libssl3", "postgresql-16", "curl", "vim"],
    );
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    submit(
        &mut x,
        &procedure_for("pp-2", "zlib1g", vec![restart_nginx()]),
    )
    .unwrap();
    approve1(&mut x, "pp-2", k).unwrap();
    // As if they had run to an end (running them would change the
    // installed versions the other procedures were made against).
    x.plans[0].state = State::RolledBack;
    x.plans[0].reason = Some(SECOND_CHECK_FAILED.to_string());
    x.plans[1].state = State::Done;
    submit(
        &mut x,
        &procedure_for("pp-3", "libssl3", vec![restart_nginx()]),
    )
    .unwrap();
    assert_eq!(approve1(&mut x, "pp-3", k).unwrap(), State::Approved);
    submit(
        &mut x,
        &procedure_for(
            "pp-4",
            "postgresql-16",
            vec![restart_nginx(), restart_ssh()],
        ),
    )
    .unwrap();
    assert_eq!(approve1(&mut x, "pp-4", k).unwrap(), State::AwaitingSecond);
    submit(
        &mut x,
        &procedure_for("pp-5", "curl", vec![restart_nginx()]),
    )
    .unwrap();
    let shown = x.show("pp-5").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    submit(&mut x, &procedure_for("pp-6", "vim", vec![restart_nginx()])).unwrap();
    x.persist().unwrap();
    (x, shown, sig)
}

/// The states and reasons of pp-1 to pp-6.
fn states(x: &Executor<Fake>) -> Vec<(State, Option<String>)> {
    (1..=6)
        .map(|n| {
            let id = format!("pp-{n}");
            let e = x.plans.iter().find(|e| e.proc.plan_id == id).unwrap();
            (e.state, e.reason.clone())
        })
        .collect()
}

/// The next start of `x` with `level` configured, after a start that ran
/// with the level `previous` (`None`: no previous level known).
fn restart(x: &Executor<Fake>, previous: Option<&str>, level: Declaration) -> Executor<Fake> {
    let mut cfg = x.cfg.clone();
    cfg.protection_level = level;
    Executor::restore_after_level(cfg, Fake::new(), &x.host.saved, previous).unwrap()
}

/// The saved state of `x` with every procedure's recorded level set to
/// `level`, or removed (a state saved before it was recorded).
fn with_plan_levels(x: &Executor<Fake>, level: Option<&str>) -> Vec<u8> {
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    for p in v["plans"].as_array_mut().unwrap() {
        let m = p.as_object_mut().unwrap();
        match level {
            Some(l) => m.insert("protection_level".into(), serde_json::json!(l)),
            None => m.remove("protection_level"),
        };
    }
    serde_json::to_vec(&v).unwrap()
}

fn all_invalid(x: &Executor<Fake>) -> bool {
    states(x)[2..]
        .iter()
        .all(|s| *s == (State::Invalid, Some(PROTECTION_LEVEL_LOWERED.to_string())))
}

/// The four waiting procedures of the fixture made `invalid`, each
/// having recorded Protect-1: a level higher than `after` or not.
fn lowered(before: &'static str, after: &'static str) -> LevelLowered {
    let higher = protection_level_lowered("PL1", after);
    counted(before, after, 0, if higher { 4 } else { 0 })
}

/// The four waiting procedures of the fixture made `invalid`, with how
/// many had recorded no level and how many a higher one.
fn counted(
    before: &'static str,
    after: &'static str,
    no_record: usize,
    higher_record: usize,
) -> LevelLowered {
    LevelLowered {
        before,
        after,
        approved: 1,
        awaiting_second: 1,
        pending: 2,
        no_record,
        higher_record,
    }
}

/// Protect-1 to Protect-0: the three waiting states become `invalid`
/// with the fixed reason and are counted by state; the ended procedures
/// keep their state and reason. Nothing made `invalid` can be
/// approved or run afterwards, also not once the level is raised again.
#[test]
fn a_lowered_level_invalidates_every_waiting_procedure() {
    let k = Key::new(1);
    let (x, shown, sig) = host_with_every_state(&k);
    let before = states(&x);
    assert_eq!(
        before.iter().map(|s| s.0).collect::<Vec<_>>(),
        [
            State::RolledBack,
            State::Done,
            State::Approved,
            State::AwaitingSecond,
            State::Pending,
            State::Pending
        ]
    );
    let mut y = restart(&x, Some("PL1"), PL0);
    let after = states(&y);
    // Ended: untouched.
    assert_eq!(after[..2], before[..2]);
    for (n, s) in after[2..].iter().enumerate() {
        assert_eq!(
            *s,
            (State::Invalid, Some(PROTECTION_LEVEL_LOWERED.to_string())),
            "pp-{}",
            n + 3
        );
    }
    assert_eq!(y.take_level_lowered(), Some(lowered("PL1", "PL0")));
    assert_eq!(y.take_level_lowered(), None);
    assert!(y.plans.iter().all(|e| e.issued.is_none()));

    // The existing refusals: an `invalid` procedure is not approved, not
    // approved a second time, and never picked to run.
    assert_eq!(
        y.approve("pp-5", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Err(no("not_pending"))
    );
    assert_eq!(approve1(&mut y, "pp-6", &k), Err(no("not_pending")));
    assert_eq!(
        y.show_second("pp-4").map(|_| ()),
        Err(no("not_awaiting_second"))
    );
    let log = y.host.log.clone();
    assert!(y.run_next().is_none());
    assert_eq!(y.host.log, log, "nothing taken or applied");
    assert_eq!(states(&y), after);

    // The level raised again: nothing comes back.
    let mut z = restart(&y, Some("PL0"), PL1);
    assert_eq!(z.take_level_lowered(), None);
    assert_eq!(states(&z), after);
    assert!(z.run_next().is_none());
}

/// Every step down of the effective level is a lowering, whatever the
/// levels: a host not declared, or declared with a value that is not a
/// level, counts as Protect-2.
#[test]
fn every_step_down_of_the_effective_level_invalidates() {
    let k = Key::new(1);
    let (x, ..) = host_with_every_state(&k);
    for (was, now) in [
        ("PL1", PL0),
        ("PL2", PL1),
        ("PL2", PL0),
        ("PL3", PL2),
        ("PL3", PL0),
        ("not_declared", PL1),
        ("not_declared", PL0),
        ("invalid", PL1),
        ("PL3", Declaration::NotDeclared),
        ("PL3", Declaration::Invalid),
    ] {
        let mut y = restart(&x, Some(was), now);
        assert_eq!(
            y.take_level_lowered(),
            Some(lowered(now_code(was), now.code())),
            "{was} {now:?}"
        );
        assert!(all_invalid(&y), "{was} {now:?}");
        assert_eq!(states(&y)[..2], states(&x)[..2], "{was} {now:?}");
    }
}

/// The fixed word of a level code.
fn now_code(code: &str) -> &'static str {
    Declaration::from_code(code).unwrap().code()
}

/// A raised level and the same effective level change nothing.
#[test]
fn a_raised_or_unchanged_level_invalidates_nothing() {
    let k = Key::new(1);
    let (x, ..) = host_with_every_state(&k);
    for (was, now) in [
        // Raised.
        ("PL0", PL1),
        ("PL0", PL2),
        ("PL1", PL2),
        ("PL1", PL3),
        ("PL1", Declaration::NotDeclared),
        ("PL1", Declaration::Invalid),
        ("PL2", PL3),
        ("not_declared", PL3),
        // The same.
        ("PL1", PL1),
        ("PL2", PL2),
        ("not_declared", Declaration::NotDeclared),
        // Another word, the same effective level.
        ("not_declared", PL2),
        ("PL2", Declaration::NotDeclared),
        ("invalid", PL2),
        ("PL2", Declaration::Invalid),
        ("invalid", Declaration::NotDeclared),
    ] {
        let mut y = restart(&x, Some(was), now);
        assert_eq!(y.take_level_lowered(), None, "{was} {now:?}");
        assert_eq!(states(&y), states(&x), "{was} {now:?}");
        assert!(
            y.plans.iter().any(|e| e.issued.is_some()),
            "{was} {now:?}: the record shown is kept"
        );
    }
}

/// No previous level known: what waits is made `invalid`, whatever the
/// level configured (also a higher one); with no procedure, or only
/// ended ones, nothing happens.
#[test]
fn no_previous_level_invalidates_what_waits_and_nothing_else() {
    let k = Key::new(1);
    let (x, ..) = host_with_every_state(&k);
    for now in [PL0, PL1, PL2, Declaration::NotDeclared] {
        let mut y = restart(&x, None, now);
        assert_eq!(
            y.take_level_lowered(),
            Some(lowered(LEVEL_UNKNOWN, now.code())),
            "{now:?}"
        );
        assert!(all_invalid(&y), "{now:?}");
        assert_eq!(states(&y)[..2], states(&x)[..2], "{now:?}");
    }
    // No procedure at all.
    let mut empty = exec(SecondSigner::Same, &[&k]);
    empty.cfg.protection_level = PL1;
    empty.persist().unwrap();
    let mut y = restart(&empty, None, PL0);
    assert_eq!(y.take_level_lowered(), None);
    assert!(y.plans.is_empty());
    // Only ended ones.
    let mut ended = exec(SecondSigner::Same, &[&k]);
    ended.cfg.protection_level = PL1;
    submit(&mut ended, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut ended, "pp-1", &k).unwrap();
    ended.plans[0].state = State::Done;
    ended.persist().unwrap();
    let mut y = restart(&ended, None, PL0);
    assert_eq!(y.take_level_lowered(), None);
    assert_eq!(y.state("pp-1"), Some(State::Done));
}

/// A previous level that is not a level (a damaged record) counts as
/// lowered: more is made `invalid`, never less, and its text is not
/// kept.
#[test]
fn a_previous_level_that_is_not_a_level_counts_as_lowered() {
    let k = Key::new(1);
    let (x, ..) = host_with_every_state(&k);
    for was in ["", "PL9", "pl1", "PL1 <x>\n"] {
        let mut y = restart(&x, Some(was), PL1);
        assert_eq!(
            y.take_level_lowered(),
            Some(lowered(LEVEL_UNKNOWN, "PL1")),
            "{was:?}"
        );
        assert!(all_invalid(&y));
    }
}

/// Each procedure records the level it was accepted under.
#[test]
fn a_procedure_records_the_level_it_was_accepted_under() {
    let k = Key::new(1);
    for d in [PL0, PL1] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.cfg.protection_level = d;
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
        assert_eq!(v["plans"][0]["protection_level"], d.code());
    }
}

/// A start with the lower level stopped after its level was logged and
/// before its changes were saved: the next start finds the same level as
/// the previous one, and still makes `invalid` every procedure accepted
/// under the higher level, from the procedure's own record. So does a
/// procedure with no level recorded (a state saved before it was), and
/// one whose record is not a level.
#[test]
fn the_level_recorded_on_a_procedure_decides_at_every_start() {
    let k = Key::new(1);
    let (x, ..) = host_with_every_state(&k);
    // The state as before the lowering; the previous start already PL0.
    let mut y = restart(&x, Some("PL0"), PL0);
    assert_eq!(y.take_level_lowered(), Some(lowered("PL0", "PL0")));
    assert!(all_invalid(&y));
    assert_eq!(states(&y)[..2], states(&x)[..2]);
    // Any number of starts later, from the same saved state.
    for previous in ["PL0", "PL1", "PL2"] {
        assert!(all_invalid(&restart(&x, Some(previous), PL0)), "{previous}");
    }
    // No level recorded, or not a level: the same level as before, still
    // `invalid`.
    for level in [None, Some("PL9"), Some("")] {
        let mut cfg = x.cfg.clone();
        cfg.protection_level = PL1;
        let bytes = with_plan_levels(&x, level);
        let mut y = Executor::restore_after_level(cfg, Fake::new(), &bytes, Some("PL1")).unwrap();
        assert_eq!(
            y.take_level_lowered(),
            Some(counted("PL1", "PL1", 4, 0)),
            "{level:?}"
        );
        assert!(all_invalid(&y), "{level:?}");
    }
    // Accepted under a lower level than the one in force: untouched.
    let mut cfg = x.cfg.clone();
    cfg.protection_level = PL1;
    let bytes = with_plan_levels(&x, Some("PL0"));
    let mut y = Executor::restore_after_level(cfg, Fake::new(), &bytes, Some("PL1")).unwrap();
    assert_eq!(y.take_level_lowered(), None);
    assert_eq!(states(&y), states(&x));
    // The plain restore (no previous level to give) compares them too.
    let mut cfg = x.cfg.clone();
    cfg.protection_level = PL0;
    let y = Executor::restore(cfg, Fake::new(), &x.host.saved).unwrap();
    assert!(all_invalid(&y));
}

/// V2, right before a run: an approved procedure accepted under a higher
/// level than the one in force, or with none recorded, becomes `invalid`
/// before the snapshot, with no start in between. One accepted under a
/// lower level runs.
#[test]
fn v2_refuses_a_procedure_accepted_under_a_higher_level() {
    let k = Key::new(1);
    for recorded in [
        Some("PL1"),
        Some("PL2"),
        Some("not_declared"),
        Some("x"),
        None,
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.cfg.protection_level = PL1;
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
        x.plans[0].protection_level = recorded.map(str::to_string);
        x.cfg.protection_level = PL0;
        let log = x.host.log.clone();
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::Invalid, Some(PROTECTION_LEVEL_LOWERED)),
            "{recorded:?}"
        );
        assert_eq!(
            x.host.log, log,
            "{recorded:?}: no snapshot, nothing applied"
        );
        assert!(x.run_next().is_none());
    }
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.protection_level = PL0;
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.cfg.protection_level = PL1;
    assert_eq!(run_done(&mut x).state, State::Done);
}

/// Only the three waiting states are touched: a procedure being applied,
/// checked or rolled back, and one that ended in any way, keeps its
/// state and its reason.
#[test]
fn only_waiting_procedures_are_invalidated() {
    let all = [
        State::Pending,
        State::AwaitingSecond,
        State::Approved,
        State::Running,
        State::Verifying,
        State::Done,
        State::Rejected,
        State::Expired,
        State::Invalid,
        State::RollingBack,
        State::RolledBack,
        State::AwaitingReboot,
        State::NeedsAttention,
        State::Superseded,
    ];
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.protection_level = PL1;
    for (n, _) in all.iter().enumerate() {
        // A package of its own, so that all of them wait.
        let pkg = format!("pkg-{n}");
        with_packages(&mut x, &[&pkg]);
        submit(
            &mut x,
            &procedure_for(&format!("pp-{n}"), &pkg, vec![restart_nginx()]),
        )
        .unwrap();
    }
    // The states set as they are (the function is called alone: a real
    // start would first end what it finds running).
    for (e, state) in x.plans.iter_mut().zip(all) {
        e.state = state;
        e.reason = Some("as_before".to_string());
    }
    x.cfg.protection_level = PL0;
    x.note_protection_level(Some("PL1"));
    for (e, state) in x.plans.iter().zip(all) {
        let waiting = matches!(
            state,
            State::Pending | State::AwaitingSecond | State::Approved
        );
        let want = if waiting {
            (State::Invalid, PROTECTION_LEVEL_LOWERED)
        } else {
            (state, "as_before")
        };
        assert_eq!((e.state, e.reason.as_deref()), (want.0, Some(want.1)));
    }
    assert_eq!(
        x.take_level_lowered(),
        Some(LevelLowered {
            before: "PL1",
            after: "PL0",
            approved: 1,
            awaiting_second: 1,
            pending: 1,
            no_record: 0,
            higher_record: 3,
        })
    );
}

/// Each procedure made `invalid` is counted once by what it recorded:
/// no level (or not a level), a level higher than the one in force, or
/// neither. Some with no record and some with a higher one, at a start
/// with the same level as the previous one, are counted apart.
#[test]
fn what_each_procedure_recorded_is_counted_in_one_bucket() {
    let k = Key::new(1);
    let (x, ..) = host_with_every_state(&k);
    // The waiting ones are the last four: the first two of them lose
    // their record (one removed, one not a level), the others keep PL1.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    let plans = v["plans"].as_array_mut().unwrap();
    assert_eq!(plans.len(), 6);
    plans[2].as_object_mut().unwrap().remove("protection_level");
    plans[3]["protection_level"] = serde_json::json!("PL9");
    let bytes = serde_json::to_vec(&v).unwrap();
    // The same level as the previous start, lower than the records.
    let mut cfg = x.cfg.clone();
    cfg.protection_level = PL0;
    let mut y =
        Executor::restore_after_level(cfg.clone(), Fake::new(), &bytes, Some("PL0")).unwrap();
    assert_eq!(y.take_level_lowered(), Some(counted("PL0", "PL0", 2, 2)));
    assert!(all_invalid(&y));
    // The same level as the records: only the two with no record.
    cfg.protection_level = PL1;
    let mut y =
        Executor::restore_after_level(cfg.clone(), Fake::new(), &bytes, Some("PL1")).unwrap();
    let got = y.take_level_lowered().unwrap();
    assert_eq!(
        (
            got.approved + got.awaiting_second + got.pending,
            got.no_record,
            got.higher_record
        ),
        (2, 2, 0)
    );
    // The host lowered from a level above the records, which are not
    // higher than the one in force: two in neither bucket.
    let mut y = Executor::restore_after_level(cfg, Fake::new(), &bytes, Some("PL2")).unwrap();
    assert_eq!(y.take_level_lowered(), Some(counted("PL2", "PL1", 2, 0)));
    // In every case no procedure is counted twice.
    for (previous, now) in [(None, PL0), (Some("PL3"), PL0), (Some("PL0"), PL2)] {
        let mut cfg = x.cfg.clone();
        cfg.protection_level = now;
        let mut y = Executor::restore_after_level(cfg, Fake::new(), &bytes, previous).unwrap();
        if let Some(l) = y.take_level_lowered() {
            let total = l.approved + l.awaiting_second + l.pending;
            assert!(
                l.no_record + l.higher_record <= total,
                "{previous:?} {now:?}"
            );
            assert_eq!(l.no_record, 2, "{previous:?} {now:?}");
        }
    }
}

/// The rule itself, for every pair of codes.
#[test]
fn lowered_means_a_lower_effective_level() {
    let rank = |c: &str| match c {
        "PL0" => 0,
        "PL1" => 1,
        "PL3" => 3,
        // PL2, not_declared and invalid.
        _ => 2,
    };
    let codes = pezate_plan_model::protection_level::CODES;
    assert_eq!(codes.len(), 6);
    for b in codes {
        for a in codes {
            assert_eq!(protection_level_lowered(b, a), rank(a) < rank(b), "{b} {a}");
        }
        assert!(protection_level_lowered(b, "PL9"));
        assert!(protection_level_lowered("PL9", b));
    }
}

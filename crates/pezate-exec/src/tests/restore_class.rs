// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The display classes of a `needs_attention` procedure
//! ([`restore_class`]): one fixed table, every known reason placed on
//! purpose, everything else `state_unknown`; each class holds the host.
//! And V2's refusal while dpkg left packages part-way
//! ([`DPKG_INTERRUPTED`]).

use super::*;

/// Every `needs_attention` reason this crate and the crates it reads
/// name: the classes of [`attention_class`], the snapper helper's
/// refusals before the switch, the diff restore's codes and the codes
/// of the gates the helper checks. A new reason in one of these lists
/// fails [`every_known_reason_is_placed`] until it is placed.
fn known_reasons() -> Vec<&'static str> {
    use diff::codes::{self, Group};
    let mut all: Vec<&'static str> = Vec::new();
    all.extend(RESUMABLE_REASONS);
    all.extend(PLAN_ACTION_REASONS);
    all.extend(SAFETY_LOST_REASONS);
    all.extend(pezate_rollback_core::codes::RETRYABLE);
    all.extend([
        diff::DIFF_APPLY_MISMATCH,
        diff::DIFF_RESTORE_INCOMPLETE,
        diff::DIFF_BACKUP_LEVEL_RAISED,
        diff::DIFF_BACKUP_BACKEND_CHANGED,
        diff::DIFF_RESTORE_BUSY,
        pezate_rollback_core::boot::BOOT_CHANGED_SINCE_SNAPSHOT,
        pezate_rollback_core::boot::BOOT_COMPARE_FAILED,
    ]);
    // Every code of the diff helper but its successes and `busy` (given
    // as `diff_restore_busy`).
    all.extend(
        codes::CODES
            .iter()
            .filter(|(c, _, g)| *g != Group::Success && *c != "busy")
            .map(|(c, _, _)| *c),
    );
    all.sort_unstable();
    all.dedup();
    all
}

#[test]
fn every_known_reason_is_placed() {
    for r in known_reasons() {
        assert!(
            RESTORE_CLASSES.iter().any(|(c, _)| *c == r),
            "{r} has no display class: place it in RESTORE_CLASSES"
        );
    }
}

#[test]
fn the_table_is_fixed_codes_each_once() {
    for (i, (c, _)) in RESTORE_CLASSES.iter().enumerate() {
        assert!(
            !RESTORE_CLASSES[..i].iter().any(|(d, _)| d == c),
            "{c} twice"
        );
        assert!(
            !c.is_empty()
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{c}"
        );
    }
}

/// The host hold and the display class never disagree on "nothing was
/// switched": class B is `recovery_required` but for the diff restore's
/// refusals before any change, which are `rollback_failed`; class C
/// never is `recovery_required` but for the diff backup's own codes
/// (outside the classes of [`attention_class`] by name).
#[test]
fn the_classes_agree_with_the_hold() {
    use diff::codes::{self, Group};
    let refused_before_change = |r: &str| {
        r == diff::DIFF_RESTORE_BUSY
            || matches!(
                codes::group(r),
                Group::BeforeChange | Group::NotCovered | Group::Refused
            ) && codes::CODES.iter().any(|(c, _, _)| *c == r)
    };
    for r in PLAN_ACTION_REASONS {
        let want = if refused_before_change(r) {
            RestoreClass::RollbackFailed
        } else {
            RestoreClass::RecoveryRequired
        };
        assert_eq!(restore_class(Some(r)), want, "{r}");
    }
    for r in SAFETY_LOST_REASONS {
        assert_ne!(
            restore_class(Some(r)),
            RestoreClass::RecoveryRequired,
            "{r}"
        );
    }
    // As the design table names them.
    for (r, want) in [
        (ROLLBACK_DEFAULT_MISMATCH, RestoreClass::RollbackFailed),
        (ROLLBACK_NOT_BOOTED, RestoreClass::RollbackFailed),
        (ROLLBACK_KERNEL_MISMATCH, RestoreClass::RollbackFailed),
        ("rollback_bad_input", RestoreClass::RollbackFailed),
        (ROLLBACK_INTERRUPTED, RestoreClass::StateUnknown),
        (ROLLBACK_OUTCOME_UNKNOWN, RestoreClass::StateUnknown),
        (ROLLBACK_TARGET_UNKNOWN, RestoreClass::StateUnknown),
        (ROLLBACK_UNVERIFIED, RestoreClass::StateUnknown),
        ("rollback_timeout", RestoreClass::StateUnknown),
        ("rollback_start_failed", RestoreClass::StateUnknown),
        ("rollback_job_incomplete", RestoreClass::StateUnknown),
        ("rollback_result_missing", RestoreClass::StateUnknown),
        ("rollback_result_invalid", RestoreClass::StateUnknown),
        ("rollback_result_stale", RestoreClass::StateUnknown),
        ("rollback_result_mismatch", RestoreClass::StateUnknown),
        (diff::DIFF_RESTORE_INCOMPLETE, RestoreClass::StateUnknown),
        (diff::DIFF_APPLY_MISMATCH, RestoreClass::RecoveryRequired),
    ] {
        assert_eq!(restore_class(Some(r)), want, "{r}");
    }
    // The snapper helper's refusals before the switch.
    for r in pezate_rollback_core::codes::RETRYABLE {
        assert_eq!(restore_class(Some(r)), RestoreClass::RollbackFailed, "{r}");
    }
}

/// The diff helper's codes follow its groups: refused before any change
/// is `rollback_failed`; a host that may have changed, or a place that
/// cannot be trusted, is `state_unknown`.
#[test]
fn the_diff_codes_follow_their_groups() {
    use diff::codes::{Group, CODES};
    for (c, _, g) in CODES {
        let want = match g {
            Group::Success => continue,
            Group::BeforeChange | Group::NotCovered | Group::Refused => {
                RestoreClass::RollbackFailed
            }
            Group::CheckBypassed | Group::StoreUnhealthy | Group::MaybeChanged => {
                RestoreClass::StateUnknown
            }
        };
        if *c == "busy" {
            assert_eq!(restore_class(Some(diff::DIFF_RESTORE_BUSY)), want);
            continue;
        }
        assert_eq!(restore_class(Some(c)), want, "{c}");
    }
}

#[test]
fn anything_else_is_state_unknown() {
    for r in [
        None,
        Some(""),
        Some("a_new_reason"),
        Some("snapper_failed"),
        Some("ROLLBACK_MANUAL_REQUIRED"),
        Some("rollback_manual_required "),
        Some("rollback_manual_required\n"),
        Some("\u{1b}[31m"),
    ] {
        assert_eq!(restore_class(r), RestoreClass::StateUnknown, "{r:?}");
    }
}

#[test]
fn the_codes_and_sentences_are_fixed_ascii() {
    assert_eq!(
        RestoreClass::ALL.map(RestoreClass::code),
        ["recovery_required", "rollback_failed", "state_unknown"]
    );
    for c in RestoreClass::ALL {
        assert_eq!(RestoreClass::from_code(c.code()), Some(c));
        let t = c.text();
        assert!(t.bytes().all(|b| (0x20..0x7f).contains(&b)), "{t}");
        assert!(t.ends_with("pezate applies nothing until then."), "{t}");
    }
    assert_eq!(RestoreClass::from_code("other"), None);
    // Never says the host is untouched: a step may have stopped half-way.
    assert!(RECOVERY_REQUIRED_TEXT.contains("may be partly changed"));
    // Method-neutral: the class also covers the diff backup's codes.
    assert!(STATE_UNKNOWN_TEXT.contains("see Recovery in the README"));
    for c in RestoreClass::ALL {
        assert!(
            !c.text().contains("snapper") && !c.text().contains("btrfs"),
            "{c:?}"
        );
    }
}

/// `pp-1` left `needs_attention` with `reason`, `pp-2` approved, and
/// the state saved unpaused: the class alone must hold the host.
fn held_with(k: &Key, reason: &str) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    with_packages(&mut x, &["zlib1g"]);
    x.cfg.rollback_mode = RollbackMode::Manual;
    x.host.fail_on = Some("unit");
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    submit(&mut x, &procedure_for("pp-2", "zlib1g", vec![])).unwrap();
    approve1(&mut x, "pp-2", k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::NeedsAttention);
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["reason"] = serde_json::json!(reason);
    v["paused"] = serde_json::json!(false);
    let saved = serde_json::to_vec(&v).unwrap();
    Executor::restore(x.cfg.clone(), Fake::new(), &saved).unwrap()
}

/// For each class, V2 refuses the next plan with `host_blocked` and
/// nothing is applied: neither the snapshot nor the packages.
#[test]
fn every_class_holds_the_next_plan() {
    let k = Key::new(1);
    for (reason, class) in [
        (ROLLBACK_MANUAL_REQUIRED, RestoreClass::RecoveryRequired),
        (ROLLBACK_DEFAULT_MISMATCH, RestoreClass::RollbackFailed),
        ("snapper_not_started", RestoreClass::RollbackFailed),
        (ROLLBACK_OUTCOME_UNKNOWN, RestoreClass::StateUnknown),
        ("rollback_timeout", RestoreClass::StateUnknown),
        ("a_new_reason", RestoreClass::StateUnknown),
    ] {
        let mut y = held_with(&k, reason);
        assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
        assert_eq!(restore_class(Some(reason)), class, "{reason}");
        assert!(!y.paused(), "{reason}");
        assert_eq!(y.holds().len(), 1, "{reason}");
        let e = y
            .plans
            .iter()
            .find(|e| e.proc.plan_id == "pp-2")
            .unwrap()
            .clone();
        assert!(
            matches!(y.check_before_run(&e), Err((State::Invalid, HOST_BLOCKED))),
            "{reason}"
        );
        assert!(y.run_next().is_none(), "{reason}");
        assert_eq!(y.state("pp-2"), Some(State::Approved), "{reason}");
        assert!(
            !y.host
                .log
                .iter()
                .any(|l| l.starts_with("apply") || l == "snapshot"),
            "{reason}: {:?}",
            y.host.log
        );
    }
}

/// V2: one package left part-way by dpkg refuses the run with
/// `dpkg_interrupted` before anything changes; a host that cannot tell
/// refuses too; none runs.
#[test]
fn v2_refuses_while_dpkg_was_interrupted() {
    let k = Key::new(1);
    for (count, error, want) in [
        (1, None, DPKG_INTERRUPTED),
        (7, None, DPKG_INTERRUPTED),
        (0, Some("pkgdb_unreadable"), "pkgdb_unreadable"),
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        submit(&mut x, &procedure("pp-1", vec![])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        x.host.dpkg_interrupted = count;
        x.host.dpkg_interrupted_error = error;
        let out = x.run_next().unwrap();
        assert_eq!((out.state, out.reason), (State::Invalid, Some(want)));
        assert!(
            !x.host
                .log
                .iter()
                .any(|l| l.starts_with("apply") || l == "snapshot"),
            "{:?}",
            x.host.log
        );
    }
    // None left part-way: it runs.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
}

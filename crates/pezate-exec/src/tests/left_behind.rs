// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! After a rollback that ended in [`ROLLBACK_OUTCOME_UNKNOWN`], the
//! snapshot numbers the switching side listed as newer than before its
//! switch ([`Host::rollback_left_behind`]) are kept with the procedure,
//! saved and read back. They are only reported: the state, the reason
//! and the hold on the host are those of the same rollback without them.

use super::*;

/// A procedure whose apply fails and whose rollback answers `code`, with
/// the host reporting `left`.
fn failed_rollback(
    k: &Key,
    code: &'static str,
    left: (Option<Vec<u32>>, Option<&'static str>),
) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.fail_on = Some("unit");
    x.host.rollback_result = None;
    x.host.rollback_error = Some(code);
    x.host.left_behind = left;
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::NeedsAttention);
    x
}

#[test]
fn the_numbers_are_kept_after_an_unknown_outcome() {
    let k = Key::new(1);
    let x = failed_rollback(&k, ROLLBACK_OUTCOME_UNKNOWN, (Some(vec![45, 46]), None));
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["reason"], ROLLBACK_OUTCOME_UNKNOWN);
    assert_eq!(p["left_behind"], serde_json::json!([45, 46]));
    assert!(p.get("left_behind_unread").is_none());
    // Read back at a start as they were.
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
    assert_eq!(saved_plan(&y, "pp-1")["left_behind"], p["left_behind"]);
    // The state, the reason and the hold are those without them.
    let z = failed_rollback(&k, ROLLBACK_OUTCOME_UNKNOWN, (None, None));
    let q = saved_plan(&z, "pp-1");
    assert!(q.get("left_behind").is_none());
    assert_eq!((&p["state"], &p["reason"]), (&q["state"], &q["reason"]));
    assert_eq!(x.paused, z.paused);
}

#[test]
fn the_reason_alone_is_kept_when_the_list_was_not_read() {
    let k = Key::new(1);
    let x = failed_rollback(&k, ROLLBACK_OUTCOME_UNKNOWN, (None, Some("timeout")));
    let p = saved_plan(&x, "pp-1");
    assert!(p.get("left_behind").is_none());
    assert_eq!(p["left_behind_unread"], "timeout");
}

#[test]
fn nothing_is_kept_for_another_code() {
    let k = Key::new(1);
    let x = failed_rollback(&k, "rollback_timeout", (Some(vec![45]), None));
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["reason"], "rollback_timeout");
    assert!(p.get("left_behind").is_none());
    assert!(p.get("left_behind_unread").is_none());
}

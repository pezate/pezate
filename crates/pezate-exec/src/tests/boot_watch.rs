// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's look at the boot files ([`Host::boot_inventory`]): taken
//! at step 0 and at the end of the steps (`boot_inventory_changed`), right
//! after a rollback switched, and every [`BOOT_WATCH_SECS`] while it waits
//! for the reboot (`boot_changed_while_awaiting_reboot`). Notices only:
//! nothing is refused, cancelled or switched for them.

use super::*;

use pezate_ipc::warning::{
    BOOT_CHANGED_WHILE_AWAITING_REBOOT, BOOT_INVENTORY_CHANGED, BOOT_WATCH_PARTIAL,
    BOOT_WATCH_UNAVAILABLE,
};

const BEFORE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const AFTER: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const LATER: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

fn look(x: &mut Executor<Fake>, h: &str) {
    x.host.boot_inv = Some(Ok(h.to_string()));
}

/// pp-1 (restart nginx, check it) run to `verifying`, the boot files
/// looking `BEFORE` until the apply and `after` from it on.
fn verifying_with(k: &Key, after: fn(&mut Fake)) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    look(&mut x, BEFORE);
    x.host.on_apply = Some(after);
    submit(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), unit_active()]),
    )
    .unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    x
}

/// pp-1 rolled back after a failed step, waiting for the reboot, the boot
/// files looking `BEFORE`.
fn waiting(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    look(&mut x, BEFORE);
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
    x
}

#[test]
fn an_unchanged_boot_gives_no_finding() {
    let k = Key::new(1);
    let mut x = verifying_with(&k, |_| {});
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["boot_inventory"], BEFORE);
    assert_eq!(p["boot_inventory_after"], BEFORE);
    assert!(p.get("boot_inventory_changed").is_none());
    assert!(p.get("boot_inventory_after_unavailable").is_none());
    assert!(x.warnings().is_empty());
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert!(x.warnings().is_empty());
}

#[test]
fn boot_changed_by_the_steps_is_told_while_not_done() {
    let k = Key::new(1);
    let mut x = verifying_with(&k, |h| h.boot_inv = Some(Ok(AFTER.into())));
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["boot_inventory"], BEFORE);
    assert_eq!(p["boot_inventory_after"], AFTER);
    assert_eq!(p["boot_inventory_changed"], true);
    assert_eq!(x.warnings(), [BOOT_INVENTORY_CHANGED]);
    // A notice only: the second check runs and the plan is done.
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert!(x.warnings().is_empty());
}

#[test]
fn a_look_that_cannot_be_taken_claims_no_change() {
    let k = Key::new(1);
    // At the end of the steps: no change is claimed, and why it was not
    // measured is kept as a fixed code.
    let mut x = verifying_with(&k, |h| h.boot_inv = Some(Err("boot_inventory_unreadable")));
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["boot_inventory"], BEFORE);
    assert!(p.get("boot_inventory_after").is_none());
    assert!(p.get("boot_inventory_changed").is_none());
    assert_eq!(
        p["boot_inventory_after_unavailable"],
        "boot_inventory_unreadable"
    );
    assert!(x.warnings().is_empty());
    // Kept, and not looked at again: a notice only, the plan is done.
    look(&mut x, AFTER);
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    let p = saved_plan(&x, "pp-1");
    assert!(p.get("boot_inventory_after").is_none());
    assert_eq!(
        p["boot_inventory_after_unavailable"],
        "boot_inventory_unreadable"
    );
    // A code the list does not hold, and an answer that is not a summary,
    // are kept as fixed codes.
    let x = verifying_with(&k, |h| h.boot_inv = Some(Err("something_else")));
    assert_eq!(
        saved_plan(&x, "pp-1")["boot_inventory_after_unavailable"],
        BOOT_INVENTORY_NOT_TAKEN
    );
    // The executor's own switch-only code, answered by the host, is not
    // the host's: kept as any other.
    let x = verifying_with(&k, |h| h.boot_inv = Some(Err(BOOT_SWITCH_NO_BOOT_ID)));
    assert_eq!(
        saved_plan(&x, "pp-1")["boot_inventory_after_unavailable"],
        BOOT_INVENTORY_NOT_TAKEN
    );
    let x = verifying_with(&k, |h| h.boot_inv = Some(Ok("sha256:short".into())));
    assert_eq!(
        saved_plan(&x, "pp-1")["boot_inventory_after_unavailable"],
        BOOT_WATCH_MALFORMED
    );
    // At step 0: no later look is taken either.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.boot_inv = Some(Err("boot_inventory_unreadable"));
    x.host.on_apply = Some(|h| h.boot_inv = Some(Ok(AFTER.into())));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    let p = saved_plan(&x, "pp-1");
    assert!(p.get("boot_inventory").is_none());
    assert!(p.get("boot_inventory_after").is_none());
    assert!(p.get("boot_inventory_after_unavailable").is_none());
    assert!(x.warnings().is_empty());
    // Not a summary: taken as not taken.
    let mut x = exec(SecondSigner::Same, &[&k]);
    look(&mut x, "sha256:short");
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    assert!(saved_plan(&x, "pp-1").get("boot_inventory").is_none());
}

#[test]
fn only_where_a_snapshot_is_the_restore_point() {
    let k = Key::new(1);
    let mut cfg = exec(SecondSigner::Same, &[&k]).cfg;
    cfg.restore_backend = RestoreBackend::None;
    let mut x = Executor::new(cfg, Fake::new()).unwrap();
    look(&mut x, BEFORE);
    assert_eq!(x.boot_look(), None);
    assert_eq!(x.host.boot_inv_asked.get(), 0);
}

#[test]
fn the_switch_is_looked_at_and_then_watched() {
    let k = Key::new(1);
    let mut x = waiting(&k);
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["boot_inventory_at_switch"], BEFORE);
    // The failed step came before the end of the steps.
    assert!(p.get("boot_inventory_after").is_none());
    assert!(x.warnings().is_empty());
    // Looked at right after the switch: the next look is due later.
    assert_eq!(x.boot_watch_wait(), Some(BOOT_WATCH_SECS));
    assert_eq!(x.watch_boot().unwrap(), 0);
    let asked = x.host.boot_inv_asked.get();
    advance(&mut x, BOOT_WATCH_SECS - 1);
    assert_eq!(x.boot_watch_wait(), Some(1));
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(x.host.boot_inv_asked.get(), asked, "not due, not looked");
    // Due, unchanged: nothing found.
    advance(&mut x, 1);
    assert_eq!(x.boot_watch_wait(), Some(0));
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(x.host.boot_inv_asked.get(), asked + 1);
    assert!(x.warnings().is_empty());
    assert!(saved_plan(&x, "pp-1")
        .get("boot_changed_while_awaiting_reboot")
        .is_none());
    // A look that cannot be taken marks nothing, but is told.
    advance(&mut x, BOOT_WATCH_SECS);
    x.host.boot_inv = Some(Err("boot_inventory_unreadable"));
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    assert!(saved_plan(&x, "pp-1")
        .get("boot_changed_while_awaiting_reboot")
        .is_none());
}

#[test]
fn a_watch_that_cannot_look_is_told_once_per_change() {
    let k = Key::new(1);
    let mut x = waiting(&k);
    assert_eq!(x.take_boot_watch_change(), None);
    for why in [
        "boot_inventory_limits",
        "boot_inventory_unreadable",
        "boot_inventory_unstable",
    ] {
        // Cannot look: the warning, and one change to log.
        advance(&mut x, BOOT_WATCH_SECS);
        x.host.boot_inv = Some(Err(why));
        assert_eq!(x.watch_boot().unwrap(), 0);
        assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE], "{why}");
        assert_eq!(
            x.take_boot_watch_change(),
            Some(BootWatchChange {
                unavailable: true,
                code: Some(why),
            })
        );
        // Still cannot (another reason too): no new change, the warning
        // stays.
        advance(&mut x, BOOT_WATCH_SECS);
        x.host.boot_inv = Some(Err("boot_inventory_unstable"));
        assert_eq!(x.watch_boot().unwrap(), 0);
        assert_eq!(x.take_boot_watch_change(), None);
        assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
        // Can look again, unchanged: cleared, one change to log.
        advance(&mut x, BOOT_WATCH_SECS);
        look(&mut x, BEFORE);
        assert_eq!(x.watch_boot().unwrap(), 0);
        assert!(x.warnings().is_empty(), "{why}");
        assert_eq!(
            x.take_boot_watch_change(),
            Some(BootWatchChange {
                unavailable: false,
                code: None,
            })
        );
        advance(&mut x, BOOT_WATCH_SECS);
        assert_eq!(x.watch_boot().unwrap(), 0);
        assert_eq!(x.take_boot_watch_change(), None);
    }
    // An answer that is not a summary.
    advance(&mut x, BOOT_WATCH_SECS);
    look(&mut x, "sha256:short");
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    assert_eq!(
        x.take_boot_watch_change().and_then(|c| c.code),
        Some(BOOT_WATCH_MALFORMED)
    );
    // The next look that is taken, and finds a change: the change is
    // told, the watch ends, and the warning that it cannot look goes.
    advance(&mut x, BOOT_WATCH_SECS);
    look(&mut x, LATER);
    assert_eq!(x.watch_boot().unwrap(), 1);
    assert_eq!(x.warnings(), [BOOT_CHANGED_WHILE_AWAITING_REBOOT]);
    assert_eq!(
        x.take_boot_watch_change().map(|c| c.unavailable),
        Some(false)
    );
}

#[test]
fn an_unreadable_boot_id_is_told_and_keeps_the_watch_due() {
    let k = Key::new(1);
    let mut x = waiting(&k);
    x.host.boot = String::new();
    // Due every interval still, so that it is told.
    assert_eq!(x.boot_watch_wait(), Some(BOOT_WATCH_SECS));
    advance(&mut x, BOOT_WATCH_SECS);
    assert_eq!(x.boot_watch_wait(), Some(0));
    let asked = x.host.boot_inv_asked.get();
    look(&mut x, LATER);
    assert_eq!(x.watch_boot().unwrap(), 0, "nothing marked");
    assert_eq!(x.host.boot_inv_asked.get(), asked, "not looked");
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    assert_eq!(
        x.take_boot_watch_change(),
        Some(BootWatchChange {
            unavailable: true,
            code: Some(BOOT_WATCH_NO_BOOT_ID),
        })
    );
    assert_eq!(x.boot_watch_wait(), Some(BOOT_WATCH_SECS));
    // Readable again, in the same boot: the change is found.
    x.host.boot = "boot-1".into();
    advance(&mut x, BOOT_WATCH_SECS);
    assert_eq!(x.watch_boot().unwrap(), 1);
    assert_eq!(x.warnings(), [BOOT_CHANGED_WHILE_AWAITING_REBOOT]);
    assert_eq!(
        x.take_boot_watch_change().map(|c| c.unavailable),
        Some(false)
    );
}

#[test]
fn the_unavailable_warning_ends_with_the_watch() {
    let k = Key::new(1);
    let mut x = waiting(&k);
    advance(&mut x, BOOT_WATCH_SECS);
    x.host.boot_inv = Some(Err("boot_inventory_limits"));
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    // Another boot id: nothing is watched any more, nothing is warned.
    x.host.boot = "boot-2".into();
    assert!(x.warnings().is_empty());
    // Not saved: a restart starts without it.
    x.host.boot = "boot-1".into();
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert!(y.warnings().is_empty());
}

#[test]
fn a_change_while_awaiting_reboot_is_warned_once_and_cancels_nothing() {
    let k = Key::new(1);
    let mut x = waiting(&k);
    let rollbacks = |x: &Executor<Fake>| {
        x.host
            .log
            .iter()
            .filter(|l| l.starts_with("rollback"))
            .count()
    };
    assert_eq!(rollbacks(&x), 1);
    // A kernel installed outside pezate.
    look(&mut x, LATER);
    advance(&mut x, BOOT_WATCH_SECS);
    assert_eq!(x.watch_boot().unwrap(), 1);
    assert_eq!(x.state("pp-1"), Some(State::AwaitingReboot));
    assert_eq!(x.warnings(), [BOOT_CHANGED_WHILE_AWAITING_REBOOT]);
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["boot_changed_while_awaiting_reboot"], true);
    assert_eq!(p["boot_inventory_watched"], LATER);
    assert_eq!(p["boot_inventory_at_switch"], BEFORE);
    // Once: not watched any more, and nothing else started.
    assert_eq!(x.boot_watch_wait(), None);
    advance(&mut x, BOOT_WATCH_SECS);
    look(&mut x, AFTER);
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(saved_plan(&x, "pp-1")["boot_inventory_watched"], LATER);
    assert_eq!(rollbacks(&x), 1);
    // A restart of the executor in the same boot keeps the warning.
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::AwaitingReboot));
    assert_eq!(y.warnings(), [BOOT_CHANGED_WHILE_AWAITING_REBOOT]);
}

#[test]
fn after_the_reboot_the_landing_decides_not_the_watch() {
    let k = Key::new(1);
    let mut x = waiting(&k);
    // Another boot id: the start after the reboot checks the landing, and
    // the watch looks after nothing (GRUB may have written /boot).
    x.host.boot = "boot-2".into();
    look(&mut x, LATER);
    assert_eq!(x.boot_watch_wait(), None);
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert!(x.warnings().is_empty());
    // A restart in the same boot looks again at once (the time of the
    // last look is not saved).
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.boot_watch_wait(), Some(0));
    look(&mut y, BEFORE);
    assert_eq!(y.watch_boot().unwrap(), 0);
}

#[test]
fn the_fields_survive_a_restart_and_older_states_load() {
    let k = Key::new(1);
    let mut x = waiting(&k);
    look(&mut x, LATER);
    advance(&mut x, BOOT_WATCH_SECS);
    assert_eq!(x.watch_boot().unwrap(), 1);
    let saved = x.host.saved.clone();
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &saved).unwrap();
    // Saved again by the restore: the same fields, the same values.
    let a: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    let b: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
    for f in [
        "boot_inventory",
        "boot_inventory_at_switch",
        "boot_changed_while_awaiting_reboot",
        "boot_inventory_watched",
    ] {
        assert_eq!(a["plans"][0][f], b["plans"][0][f], "{f}");
    }
    assert_eq!(b["plans"][0]["boot_inventory"], BEFORE);
    // A state saved before the fields existed: they read as empty, and
    // are left out when saved again.
    let mut old = a.clone();
    let plan = old["plans"][0].as_object_mut().unwrap();
    for f in [
        "boot_inventory",
        "boot_inventory_after",
        "boot_inventory_changed",
        "boot_inventory_at_switch",
        "boot_changed_while_awaiting_reboot",
        "boot_inventory_watched",
    ] {
        plan.remove(f);
    }
    let old = serde_json::to_vec(&old).unwrap();
    let z = Executor::restore(x.cfg.clone(), Fake::new(), &old).unwrap();
    assert_eq!(z.state("pp-1"), Some(State::AwaitingReboot));
    assert!(z.warnings().is_empty());
    assert_eq!(z.boot_watch_wait(), None, "nothing to compare with");
    let c: serde_json::Value = serde_json::from_slice(&z.host.saved).unwrap();
    let plan = c["plans"][0].as_object().unwrap();
    assert!(!plan.keys().any(|k| k.starts_with("boot_inventory")));
    assert!(!plan.contains_key("boot_changed_while_awaiting_reboot"));
    // An unknown field is still refused (the state is read strictly).
    let mut bad = a;
    bad["plans"][0]["boot_inventory_other"] = serde_json::json!(true);
    let bad = serde_json::to_vec(&bad).unwrap();
    assert!(Executor::restore(x.cfg.clone(), Fake::new(), &bad).is_err());
}

/// pp-1 rolled back after a failed step, waiting for the reboot, the boot
/// files not readable (`why`) from the start.
fn waiting_unlooked(k: &Key, why: &'static str) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.boot_inv = Some(Err(why));
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
    x
}

const NO_LOOK: &str = "boot_inventory_at_switch_unavailable";

#[test]
fn a_switch_that_cannot_be_looked_at_is_kept_warned_and_told_once() {
    let k = Key::new(1);
    let mut x = waiting_unlooked(&k, "boot_inventory_unreadable");
    let p = saved_plan(&x, "pp-1");
    assert!(p.get("boot_inventory_at_switch").is_none());
    assert_eq!(p[NO_LOOK], "boot_inventory_unreadable");
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    assert_eq!(
        x.take_boot_watch_change(),
        Some(BootWatchChange {
            unavailable: true,
            code: Some("boot_inventory_unreadable"),
        })
    );
    assert_eq!(x.take_boot_watch_change(), None, "once");
    // Never watched: nothing to compare with, and nothing told again,
    // even when /boot can be read later.
    assert_eq!(x.boot_watch_wait(), None);
    look(&mut x, LATER);
    advance(&mut x, BOOT_WATCH_SECS);
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(x.take_boot_watch_change(), None);
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    // A restart in the same boot keeps the warning, and tells nothing
    // again.
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::AwaitingReboot));
    assert_eq!(y.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    assert_eq!(y.take_boot_watch_change(), None);
    assert_eq!(saved_plan(&y, "pp-1")[NO_LOOK], "boot_inventory_unreadable");
    // An unreadable boot id: taken as the same boot, still warned.
    y.host.boot = String::new();
    assert!(y.warnings().contains(&BOOT_WATCH_UNAVAILABLE));
}

#[test]
fn the_switch_code_kept_is_a_fixed_one() {
    let k = Key::new(1);
    for (why, kept) in [
        ("boot_inventory_limits", "boot_inventory_limits"),
        ("boot_inventory_unstable", "boot_inventory_unstable"),
        ("boot_inventory_boot_missing", "boot_inventory_boot_missing"),
        ("boot_inventory_not_taken", BOOT_INVENTORY_NOT_TAKEN),
        // A code the list does not hold.
        ("some host's own text", BOOT_INVENTORY_NOT_TAKEN),
    ] {
        let mut x = waiting_unlooked(&k, why);
        assert_eq!(saved_plan(&x, "pp-1")[NO_LOOK], kept, "{why}");
        assert_eq!(
            x.take_boot_watch_change().and_then(|c| c.code),
            Some(kept),
            "{why}"
        );
        assert!(BOOT_LOOK_FAILURES.contains(&kept));
    }
    // Not a summary.
    let mut x = exec(SecondSigner::Same, &[&k]);
    look(&mut x, "sha256:short");
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
    assert_eq!(saved_plan(&x, "pp-1")[NO_LOOK], BOOT_WATCH_MALFORMED);
    // Where the look does not apply, nothing is kept or warned.
    let mut cfg = exec(SecondSigner::Same, &[&k]).cfg;
    cfg.restore_backend = RestoreBackend::None;
    let mut x = Executor::new(cfg, Fake::new()).unwrap();
    x.host.boot_inv = Some(Err("boot_inventory_unreadable"));
    assert_eq!(x.boot_look_or_why(), None);
}

#[test]
fn the_switch_warning_ends_with_the_boot_or_the_wait() {
    let k = Key::new(1);
    let mut x = waiting_unlooked(&k, "boot_inventory_limits");
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    // Another boot: not warned any more.
    x.host.boot = "boot-2".into();
    assert!(x.warnings().is_empty());
    // The start after the reboot checks the landing: the plan leaves
    // `awaiting_reboot`, the code is kept, and nothing is warned.
    let mut fresh = Fake::new();
    fresh.boot = "boot-2".into();
    let y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
    assert_ne!(y.state("pp-1"), Some(State::AwaitingReboot));
    assert!(!y.warnings().contains(&BOOT_WATCH_UNAVAILABLE));
    assert_eq!(saved_plan(&y, "pp-1")[NO_LOOK], "boot_inventory_limits");
    // The same state with the plan ended by hand: not warned.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["state"] = serde_json::json!("needs_attention");
    v["plans"][0]["reason"] = serde_json::json!("rollback_interrupted");
    let bytes = serde_json::to_vec(&v).unwrap();
    let z = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert_eq!(z.state("pp-1"), Some(State::NeedsAttention));
    assert!(!z.warnings().contains(&BOOT_WATCH_UNAVAILABLE));
}

#[test]
fn an_older_state_without_the_switch_code_warns_nothing() {
    let k = Key::new(1);
    let x = waiting_unlooked(&k, "boot_inventory_unstable");
    let mut old: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    old["plans"][0].as_object_mut().unwrap().remove(NO_LOOK);
    let old = serde_json::to_vec(&old).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &old).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::AwaitingReboot));
    assert!(y.warnings().is_empty());
    assert_eq!(y.take_boot_watch_change(), None);
    assert!(saved_plan(&y, "pp-1").get(NO_LOOK).is_none());
}

#[test]
fn a_switch_that_was_looked_at_keeps_its_bytes() {
    let k = Key::new(1);
    let mut x = waiting(&k);
    assert_eq!(x.take_boot_watch_change(), None);
    let text = String::from_utf8(x.host.saved.clone()).unwrap();
    assert!(!text.contains(NO_LOOK));
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.host.saved, x.host.saved, "saved again byte for byte");
    assert!(y.warnings().is_empty());
}

/// pp-1 rolled back after a failed step, waiting for the reboot, the boot
/// id unreadable from the start and the boot files looking as `look_as`.
fn waiting_without_boot_id(k: &Key, look_as: Result<&'static str, &'static str>) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.boot = String::new();
    x.host.boot_inv = Some(look_as.map(str::to_string));
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
    x
}

#[test]
fn a_switch_without_a_boot_id_is_kept_warned_and_told_once() {
    let k = Key::new(1);
    let mut x = waiting_without_boot_id(&k, Ok(BEFORE));
    let p = saved_plan(&x, "pp-1");
    assert!(p
        .get("rollback_boot")
        .is_none_or(serde_json::Value::is_null));
    assert_eq!(p["boot_inventory_at_switch"], BEFORE);
    assert_eq!(p[NO_LOOK], BOOT_SWITCH_NO_BOOT_ID);
    assert!(BOOT_LOOK_FAILURES.contains(&BOOT_SWITCH_NO_BOOT_ID));
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    assert_eq!(
        x.take_boot_watch_change(),
        Some(BootWatchChange {
            unavailable: true,
            code: Some(BOOT_SWITCH_NO_BOOT_ID),
        })
    );
    assert_eq!(x.take_boot_watch_change(), None, "once");
    // Never watched, with the boot id still unreadable or readable again.
    assert_eq!(x.boot_watch_wait(), None);
    look(&mut x, LATER);
    advance(&mut x, BOOT_WATCH_SECS);
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(x.take_boot_watch_change(), None);
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    x.host.boot = "boot-1".into();
    assert_eq!(x.boot_watch_wait(), None);
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(x.take_boot_watch_change(), None);
    // No switch boot to compare with: taken as the same boot.
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    assert!(!saved_plan(&x, "pp-1")
        .get("boot_changed_while_awaiting_reboot")
        .is_some_and(|v| v == true));
}

#[test]
fn a_failed_look_is_kept_over_a_missing_boot_id() {
    let k = Key::new(1);
    let mut x = waiting_without_boot_id(&k, Err("boot_inventory_unreadable"));
    let p = saved_plan(&x, "pp-1");
    assert!(p.get("boot_inventory_at_switch").is_none());
    assert_eq!(p[NO_LOOK], "boot_inventory_unreadable");
    assert_eq!(x.warnings(), [BOOT_WATCH_UNAVAILABLE]);
    assert_eq!(
        x.take_boot_watch_change().and_then(|c| c.code),
        Some("boot_inventory_unreadable")
    );
    assert_eq!(x.take_boot_watch_change(), None, "once");
}

const NO_LOOK_AFTER: &str = "boot_inventory_after_unavailable";

#[test]
fn an_apply_end_that_was_looked_at_keeps_its_bytes() {
    let k = Key::new(1);
    let x = verifying_with(&k, |_| {});
    let text = String::from_utf8(x.host.saved.clone()).unwrap();
    assert!(text.contains("boot_inventory_after"));
    assert!(!text.contains(NO_LOOK_AFTER));
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.host.saved, x.host.saved, "saved again byte for byte");
    assert!(y.warnings().is_empty());
}

#[test]
fn an_older_state_without_the_apply_end_code_is_unchanged() {
    let k = Key::new(1);
    let x = verifying_with(&k, |h| h.boot_inv = Some(Err("boot_inventory_limits")));
    let mut old: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    old["plans"][0]
        .as_object_mut()
        .unwrap()
        .remove(NO_LOOK_AFTER)
        .unwrap();
    let bytes = serde_json::to_vec(&old).unwrap();
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::Verifying));
    assert!(y.warnings().is_empty());
    let again: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
    assert_eq!(again, old, "saved again as it was");
    assert!(saved_plan(&y, "pp-1").get(NO_LOOK_AFTER).is_none());
    // With the code: kept as it was.
    let z = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(z.host.saved, x.host.saved);
    assert_eq!(
        saved_plan(&z, "pp-1")[NO_LOOK_AFTER],
        "boot_inventory_limits"
    );
}

const AT_SWITCH_PARTIAL: &str = "boot_inventory_at_switch_partial";
const AFTER_PARTIAL: &str = "boot_inventory_after_partial";

/// pp-1 rolled back after a failed step, waiting for the reboot, the boot
/// files looking `BEFORE` with a part of /boot not looked at.
fn waiting_partial(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    look(&mut x, BEFORE);
    x.host.boot_inv_partial = true;
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
    x
}

#[test]
fn a_whole_look_gives_no_partial_warning_or_field() {
    let k = Key::new(1);
    let x = waiting(&k);
    assert!(x.warnings().is_empty());
    let p = saved_plan(&x, "pp-1");
    assert!(p.get(AT_SWITCH_PARTIAL).is_none());
    let x = verifying_with(&k, |_| {});
    assert!(x.warnings().is_empty());
    assert!(saved_plan(&x, "pp-1").get(AFTER_PARTIAL).is_none());
}

#[test]
fn a_mark_at_the_switch_is_warned_while_awaiting_reboot() {
    let k = Key::new(1);
    let mut x = waiting_partial(&k);
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["boot_inventory_at_switch"], BEFORE);
    assert_eq!(p[AT_SWITCH_PARTIAL], true);
    assert_eq!(x.warnings(), [BOOT_WATCH_PARTIAL]);
    // The same look again (the same marks): no change, still warned.
    advance(&mut x, BOOT_WATCH_SECS);
    assert_eq!(x.watch_boot().unwrap(), 0);
    assert_eq!(x.warnings(), [BOOT_WATCH_PARTIAL]);
    // Kept across a restart in the same boot.
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.warnings(), [BOOT_WATCH_PARTIAL]);
    assert_eq!(y.host.saved, x.host.saved, "saved again byte for byte");
    // Another boot: not warned.
    x.host.boot = "boot-2".into();
    assert!(!x.warnings().contains(&BOOT_WATCH_PARTIAL));
}

#[test]
fn the_partial_warning_clears_when_the_mark_is_gone_at_the_next_look() {
    let k = Key::new(1);
    let mut x = waiting_partial(&k);
    assert_eq!(x.warnings(), [BOOT_WATCH_PARTIAL]);
    // The directory can be read now: another summary, without the mark.
    x.host.boot_inv_partial = false;
    look(&mut x, LATER);
    advance(&mut x, BOOT_WATCH_SECS);
    assert_eq!(x.watch_boot().unwrap(), 1);
    assert_eq!(x.warnings(), [BOOT_CHANGED_WHILE_AWAITING_REBOOT]);
    assert_eq!(x.boot_watch_wait(), None);
}

#[test]
fn a_mark_at_the_end_of_the_steps_is_warned_while_not_done() {
    let k = Key::new(1);
    // Unchanged, but with a part not looked at: only the looked-at parts
    // did not change.
    let mut x = verifying_with(&k, |h| h.boot_inv_partial = true);
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["boot_inventory_after"], BEFORE);
    assert_eq!(p[AFTER_PARTIAL], true);
    assert!(p.get("boot_inventory_changed").is_none());
    assert_eq!(x.warnings(), [BOOT_WATCH_PARTIAL]);
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert!(x.warnings().is_empty());
    assert_eq!(saved_plan(&x, "pp-1")[AFTER_PARTIAL], true, "kept");
    // Changed, with a mark: both told.
    let x = verifying_with(&k, |h| {
        h.boot_inv = Some(Ok(AFTER.into()));
        h.boot_inv_partial = true;
    });
    assert_eq!(x.warnings(), [BOOT_INVENTORY_CHANGED, BOOT_WATCH_PARTIAL]);
}

#[test]
fn an_older_state_without_the_partial_fields_is_unchanged() {
    let k = Key::new(1);
    let x = waiting_partial(&k);
    let mut old: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    old["plans"][0]
        .as_object_mut()
        .unwrap()
        .remove(AT_SWITCH_PARTIAL)
        .unwrap();
    let bytes = serde_json::to_vec(&old).unwrap();
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::AwaitingReboot));
    assert!(y.warnings().is_empty());
    let again: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
    assert_eq!(again, old, "saved again as it was");
}

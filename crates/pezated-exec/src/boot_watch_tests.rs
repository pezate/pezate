// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! While a plan waits for the reboot of its rollback, the daemon looks at
//! the boot files again every [`pezate_exec::BOOT_WATCH_SECS`]: a change
//! since the switch is logged once (`boot_changed_while_awaiting_reboot`),
//! notified once, and given in `status` as a warning. The plan stays
//! `awaiting_reboot`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pezate_exec::BOOT_WATCH_SECS;
use pezate_exec_host::systemd_actions::JobResult;
use pezate_ipc::warning::{BOOT_CHANGED_WHILE_AWAITING_REBOOT, BOOT_WATCH_PARTIAL};
use pezate_ipc::State;
use serde_json::Value;

use crate::tests::{
    approve, env, rollback_run, state_of, status, submit, wait_done, wait_for, VERIFY_POLL,
};

const BEFORE: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const LATER: &str = "sha256:3333333333333333333333333333333333333333333333333333333333333333";

fn watch_events(lines: &[Value]) -> Vec<Value> {
    lines
        .iter()
        .filter(|l| l["event"] == "boot_changed_while_awaiting_reboot")
        .cloned()
        .collect()
}

#[test]
fn a_change_while_awaiting_reboot_is_logged_notified_and_warned_once() {
    let e = env("boot-watch");
    e.seen.lock().unwrap().boot_inv = Some(BEFORE.into());
    let (d, lines) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    let to_waiting = lines
        .iter()
        .find(|l| l["event"] == "state_changed" && l["data"]["to"] == "awaiting_reboot")
        .unwrap();
    assert_eq!(to_waiting["data"]["boot_inventory_at_switch"], BEFORE);
    let snap = lines
        .iter()
        .find(|l| l["event"] == "snapshot_recorded")
        .unwrap();
    assert_eq!(snap["data"]["boot_inventory"], BEFORE);
    // Unchanged when due: nothing.
    e.seen.lock().unwrap().clock += BOOT_WATCH_SECS as i64;
    std::thread::sleep(VERIFY_POLL * 10);
    assert!(watch_events(&e.log_lines()).is_empty());
    assert!(status(&d).warnings.is_empty());
    // A kernel installed outside pezate, then the next look.
    {
        let mut s = e.seen.lock().unwrap();
        s.boot_inv = Some(LATER.into());
        s.clock += BOOT_WATCH_SECS as i64;
    }
    wait_for("boot watch", || !watch_events(&e.log_lines()).is_empty());
    let lines = e.log_lines();
    let ev = watch_events(&lines);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["data"]["op"], "boot_watch");
    assert_eq!(ev[0]["data"]["boot_inventory_at_switch"], BEFORE);
    assert_eq!(ev[0]["data"]["boot_inventory_now"], LATER);
    assert!(!ev[0].to_string().contains("pp-1"), "never the plan id");
    wait_for("notified", || {
        e.log_lines().iter().any(|l| {
            l["event"] == "notify_queued"
                && l["data"]["kind"] == "awaiting_reboot"
                && l["seq"].as_u64() > ev[0]["seq"].as_u64()
        })
    });
    // The warnings `status` gives are refreshed by the core thread after
    // its work, which comes after the save that logs and notifies: wait
    // for them rather than read them once.
    wait_for("warned", || {
        status(&d).warnings == [BOOT_CHANGED_WHILE_AWAITING_REBOOT]
    });
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    // Once: later looks do not log again.
    e.seen.lock().unwrap().clock += 2 * BOOT_WATCH_SECS as i64;
    std::thread::sleep(VERIFY_POLL * 10);
    assert_eq!(watch_events(&e.log_lines()).len(), 1);
    d.stop().unwrap();
}

fn unavailable_events(lines: &[Value]) -> Vec<Value> {
    lines
        .iter()
        .filter(|l| l["event"] == "boot_watch_unavailable")
        .cloned()
        .collect()
}

#[test]
fn a_watch_that_cannot_look_is_logged_once_per_change_and_warned() {
    use pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE;
    let e = env("boot-watch-unavailable");
    e.seen.lock().unwrap().boot_inv = Some(BEFORE.into());
    let (d, _) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    // The look cannot be taken when due.
    {
        let mut s = e.seen.lock().unwrap();
        s.boot_inv = None;
        s.clock += BOOT_WATCH_SECS as i64;
    }
    wait_for("logged", || !unavailable_events(&e.log_lines()).is_empty());
    let ev = unavailable_events(&e.log_lines());
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0]["data"]["op"], "boot_watch");
    assert_eq!(ev[0]["data"]["unavailable"], true);
    assert_eq!(ev[0]["data"]["code"], "boot_inventory_not_taken");
    wait_for("warned", || status(&d).warnings == [BOOT_WATCH_UNAVAILABLE]);
    // Still not: logged no more.
    e.seen.lock().unwrap().clock += BOOT_WATCH_SECS as i64;
    std::thread::sleep(VERIFY_POLL * 10);
    assert_eq!(unavailable_events(&e.log_lines()).len(), 1);
    // It can look again: logged once more, the warning goes.
    {
        let mut s = e.seen.lock().unwrap();
        s.boot_inv = Some(BEFORE.into());
        s.clock += BOOT_WATCH_SECS as i64;
    }
    wait_for("logged again", || {
        unavailable_events(&e.log_lines()).len() == 2
    });
    let ev = unavailable_events(&e.log_lines());
    assert_eq!(ev[1]["data"]["unavailable"], false);
    assert_eq!(ev[1]["data"]["code"], Value::Null);
    wait_for("cleared", || status(&d).warnings.is_empty());
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
}

#[test]
fn a_switch_that_cannot_be_looked_at_is_logged_once_warned_and_checked_at_load() {
    use pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE;
    let e = env("boot-watch-no-switch-look");
    // Not taken from the start: neither at step 0 nor at the switch.
    let (d, _) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    wait_for("logged", || !unavailable_events(&e.log_lines()).is_empty());
    let ev = unavailable_events(&e.log_lines());
    assert_eq!(ev.len(), 1);
    assert_ne!(ev[0]["data"]["op"], "boot_watch", "told with the switch");
    assert_eq!(ev[0]["data"]["unavailable"], true);
    assert_eq!(ev[0]["data"]["code"], "boot_inventory_not_taken");
    assert!(!ev[0].to_string().contains("pp-1"), "never the plan id");
    wait_for("warned", || status(&d).warnings == [BOOT_WATCH_UNAVAILABLE]);
    // Never watched: later looks, even taken, tell nothing.
    {
        let mut s = e.seen.lock().unwrap();
        s.boot_inv = Some(BEFORE.into());
        s.clock += 2 * BOOT_WATCH_SECS as i64;
    }
    std::thread::sleep(VERIFY_POLL * 10);
    assert_eq!(unavailable_events(&e.log_lines()).len(), 1);
    assert_eq!(status(&d).warnings, [BOOT_WATCH_UNAVAILABLE]);
    d.stop().unwrap();

    // The code is checked at load: only one of the fixed codes.
    let saved = e.saved();
    assert!(crate::audit::check_saved(&saved));
    let exec: Value = serde_json::from_str(saved.exec.as_deref().unwrap()).unwrap();
    assert_eq!(
        exec["plans"][0]["boot_inventory_at_switch_unavailable"],
        "boot_inventory_not_taken"
    );
    let with = |v: Value| {
        let mut x = exec.clone();
        x["plans"][0]["boot_inventory_at_switch_unavailable"] = v;
        let mut s = saved.clone();
        s.exec = Some(x.to_string());
        s
    };
    for code in pezate_exec::BOOT_LOOK_FAILURES {
        assert!(crate::audit::check_saved(&with((*code).into())), "{code}");
    }
    for bad in [
        "no_inventory_at_switch",
        "Boot_Inventory_Limits",
        "",
        "a\u{1b}b",
    ] {
        assert!(!crate::audit::check_saved(&with(bad.into())), "{bad:?}");
    }
    // Refused at start as state_invalid: the daemon does not start.
    let bad = with("not_a_code".into());
    std::fs::write(e.state_path(), serde_json::to_vec(&bad).unwrap()).unwrap();
    match e.try_start() {
        Err(err) => assert_eq!(err.code, "state_invalid"),
        Ok(d) => {
            d.stop().unwrap();
            panic!("started with an unknown code");
        }
    }
}

#[test]
fn a_switch_without_a_boot_id_is_logged_once_warned_and_loads() {
    use pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE;
    let e = env("boot-watch-no-switch-boot-id");
    {
        let mut s = e.seen.lock().unwrap();
        s.boot_inv = Some(BEFORE.into());
        s.no_boot_id = true;
    }
    let (d, _) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    wait_for("logged", || !unavailable_events(&e.log_lines()).is_empty());
    let ev = unavailable_events(&e.log_lines());
    assert_eq!(ev.len(), 1);
    assert_ne!(ev[0]["data"]["op"], "boot_watch", "told with the switch");
    assert_eq!(ev[0]["data"]["unavailable"], true);
    assert_eq!(ev[0]["data"]["code"], pezate_exec::BOOT_SWITCH_NO_BOOT_ID);
    wait_for("warned", || status(&d).warnings == [BOOT_WATCH_UNAVAILABLE]);
    // Never watched: later looks, with or without the boot id, tell
    // nothing.
    {
        let mut s = e.seen.lock().unwrap();
        s.boot_inv = Some(LATER.into());
        s.clock += 2 * BOOT_WATCH_SECS as i64;
    }
    std::thread::sleep(VERIFY_POLL * 10);
    {
        let mut s = e.seen.lock().unwrap();
        s.no_boot_id = false;
        s.clock += 2 * BOOT_WATCH_SECS as i64;
    }
    std::thread::sleep(VERIFY_POLL * 10);
    assert_eq!(unavailable_events(&e.log_lines()).len(), 1);
    assert!(watch_events(&e.log_lines()).is_empty());
    assert_eq!(status(&d).warnings, [BOOT_WATCH_UNAVAILABLE]);
    d.stop().unwrap();

    // The loader accepts the new code.
    let saved = e.saved();
    assert!(crate::audit::check_saved(&saved));
    let exec: Value = serde_json::from_str(saved.exec.as_deref().unwrap()).unwrap();
    assert_eq!(exec["plans"][0]["boot_inventory_at_switch"], BEFORE);
    assert_eq!(
        exec["plans"][0]["boot_inventory_at_switch_unavailable"],
        "boot_watch_boot_id_unreadable"
    );
    // It starts with it (not refused as state_invalid). What the start
    // decides about a switch whose boot is unknown is not this test's.
    let d = e.start_sim(e.sim(JobResult::Done, "rolled_back"));
    assert!(state_of(&d, "pp-1").is_some());
    d.stop().unwrap();
}

#[test]
fn an_apply_end_that_cannot_be_looked_at_is_logged_once_and_checked_at_load() {
    let e = env("boot-after-no-look");
    {
        let mut s = e.seen.lock().unwrap();
        s.boot_inv = Some(BEFORE.into());
        s.boot_inv_lost_on_apply = true;
    }
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    approve(&d, &e.key, "pp-1");
    wait_done(&e, &d, &["pp-1"]);
    // A notice only, like a change found then: no status warning, and
    // nothing claimed as changed.
    assert!(status(&d).warnings.is_empty());
    d.stop().unwrap();
    let lines = e.log_lines();
    let snap = lines
        .iter()
        .find(|l| l["event"] == "snapshot_recorded")
        .unwrap();
    assert_eq!(snap["data"]["boot_inventory"], BEFORE);
    let told: Vec<&Value> = lines
        .iter()
        .filter(|l| l["data"].get("boot_inventory_after_unavailable").is_some())
        .collect();
    assert_eq!(told.len(), 1, "once");
    assert_eq!(told[0]["event"], "state_changed");
    assert_eq!(told[0]["data"]["from"], "running");
    assert_eq!(
        told[0]["data"]["boot_inventory_after_unavailable"],
        "boot_inventory_not_taken"
    );
    assert!(told[0]["data"].get("boot_inventory_after").is_none());
    assert!(told[0]["data"].get("boot_inventory_changed").is_none());
    assert!(!lines
        .iter()
        .any(|l| l["data"].get("boot_inventory_after").is_some()));

    // Kept with the plan, and checked at load: only one of the fixed codes.
    let saved = e.saved();
    assert!(crate::audit::check_saved(&saved));
    let exec: Value = serde_json::from_str(saved.exec.as_deref().unwrap()).unwrap();
    assert_eq!(
        exec["plans"][0]["boot_inventory_after_unavailable"],
        "boot_inventory_not_taken"
    );
    let with = |v: Option<Value>| {
        let mut x = exec.clone();
        match v {
            Some(v) => x["plans"][0]["boot_inventory_after_unavailable"] = v,
            None => {
                x["plans"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove("boot_inventory_after_unavailable");
            }
        }
        let mut s = saved.clone();
        s.exec = Some(x.to_string());
        s
    };
    // Carried to the plan's `status` answer as the fixed code.
    let listed = |s: &crate::audit::Saved| {
        crate::view::View::parse(s.exec.as_deref().unwrap().as_bytes())
            .unwrap()
            .listed()
            .remove(0)
            .boot_inventory_after_unavailable
    };
    assert_eq!(
        listed(&saved).as_deref(),
        Some(pezate_exec::BOOT_INVENTORY_NOT_TAKEN)
    );
    assert_eq!(listed(&with(None)), None);
    assert_eq!(
        listed(&with(Some(pezate_exec::BOOT_SWITCH_NO_BOOT_ID.into()))),
        None
    );
    assert_eq!(listed(&with(Some("a\u{1b}b".into()))), None);
    // A state saved before the field: still accepted.
    assert!(crate::audit::check_saved(&with(None)));
    for code in pezate_exec::BOOT_LOOK_FAILURES
        .iter()
        .filter(|c| **c != pezate_exec::BOOT_SWITCH_NO_BOOT_ID)
    {
        assert!(
            crate::audit::check_saved(&with(Some((*code).into()))),
            "{code}"
        );
    }
    // The switch-only code is refused here: the end of the steps does not
    // read the boot id.
    for bad in [
        pezate_exec::BOOT_SWITCH_NO_BOOT_ID,
        "boot_id_unreadable",
        "Boot_Inventory_Limits",
        "",
        "a\u{1b}b",
    ] {
        assert!(
            !crate::audit::check_saved(&with(Some(bad.into()))),
            "{bad:?}"
        );
    }
    // Refused at start as state_invalid: the daemon does not start.
    let bad = with(Some("not_a_code".into()));
    std::fs::write(e.state_path(), serde_json::to_vec(&bad).unwrap()).unwrap();
    match e.try_start() {
        Err(err) => assert_eq!(err.code, "state_invalid"),
        Ok(d) => {
            d.stop().unwrap();
            panic!("started with an unknown code");
        }
    }
}

#[test]
fn a_switch_look_with_a_mark_is_logged_and_warned() {
    let e = env("boot-watch-partial");
    {
        let mut s = e.seen.lock().unwrap();
        s.boot_inv = Some(BEFORE.into());
        s.boot_inv_partial = true;
    }
    let (d, lines) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    let to_waiting = lines
        .iter()
        .find(|l| l["event"] == "state_changed" && l["data"]["to"] == "awaiting_reboot")
        .unwrap();
    assert_eq!(to_waiting["data"]["boot_inventory_at_switch"], BEFORE);
    assert_eq!(to_waiting["data"]["boot_inventory_at_switch_partial"], true);
    wait_for("warned", || status(&d).warnings == [BOOT_WATCH_PARTIAL]);
    // The directory can be read again: the next look differs, the change
    // is told and the partial warning goes.
    {
        let mut s = e.seen.lock().unwrap();
        s.boot_inv = Some(LATER.into());
        s.boot_inv_partial = false;
        s.clock += BOOT_WATCH_SECS as i64;
    }
    wait_for("changed", || {
        status(&d).warnings == [BOOT_CHANGED_WHILE_AWAITING_REBOOT]
    });
    d.stop().unwrap();
}

#[test]
fn a_whole_switch_look_has_no_partial_field() {
    let e = env("boot-watch-whole");
    e.seen.lock().unwrap().boot_inv = Some(BEFORE.into());
    let (d, lines) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    let to_waiting = lines
        .iter()
        .find(|l| l["event"] == "state_changed" && l["data"]["to"] == "awaiting_reboot")
        .unwrap();
    assert!(to_waiting["data"]
        .get("boot_inventory_at_switch_partial")
        .is_none());
    assert!(status(&d).warnings.is_empty());
    d.stop().unwrap();
}

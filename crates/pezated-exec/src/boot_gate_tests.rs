// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Gate 1 of the boot-pin and boot-part checks in the daemon: `status` gives the last look at
//! the boot configuration, a refusal at `submit` logs its detail, class
//! and package with `plan_refused`, and one at `show` is saved with the
//! procedure, given in `list` and logged once with the `state_changed`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use pezate_exec::boot;
use pezate_ipc::{AdminRequest, BootCheck, BootRefused, PlanRequest, State};
use serde_json::Value;

use crate::event_kind;
use crate::server::Kind;
use crate::tests::{call, env, list, procedure, status, submit};

fn events(e: &crate::tests::Env, kind: &str) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == kind)
        .map(|l| l["data"].clone())
        .collect()
}

#[test]
fn status_gives_the_boot_check_from_the_start() {
    let e = env("boot-status");
    let d = e.start();
    assert_eq!(
        status(&d).boot_check,
        Some(BootCheck {
            eligible: true,
            code: None,
            detail: None
        })
    );
    d.stop().unwrap();

    e.seen.lock().unwrap().boot_finding = Some(pezate_exec::BootFinding {
        code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        detail: "default_grub",
    });
    let d = e.start();
    assert_eq!(
        status(&d).boot_check,
        Some(BootCheck {
            eligible: false,
            code: Some(boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED.into()),
            detail: Some("default_grub".into()),
        })
    );
    d.stop().unwrap();
}

/// `/` not the top-level subvolume at the start gives the host-level
/// warning in `status` (set with the other warnings after the boot look);
/// another gate 1 finding does not.
#[test]
fn status_warns_from_the_start_when_root_is_not_the_top_level() {
    let code = pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING.to_string();
    let e = env("boot-rolled-back");
    e.seen.lock().unwrap().boot_finding = Some(pezate_exec::BootFinding {
        code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        detail: boot::NEXT_UPDATE_PINS,
    });
    let d = e.start();
    assert!(status(&d).warnings.contains(&code));
    d.stop().unwrap();

    e.seen.lock().unwrap().boot_finding = Some(pezate_exec::BootFinding {
        code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        detail: "default_grub",
    });
    let d = e.start();
    assert!(!status(&d).warnings.contains(&code));
    d.stop().unwrap();
}

/// Gate 1's answer is not stored: each start looks again, so the
/// warning is there after a restart while `/` is still not the top level,
/// and gone after the first start that finds the normal layout.
#[test]
fn the_rolled_back_warning_follows_each_start_s_look() {
    let code = pezate_ipc::warning::HOST_ROLLED_BACK_NOT_APPLYING.to_string();
    let e = env("boot-rolled-back-restart");
    let pinned = pezate_exec::BootFinding {
        code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
        detail: boot::NEXT_UPDATE_PINS,
    };
    e.seen.lock().unwrap().boot_finding = Some(pinned);
    for _ in 0..2 {
        let d = e.start();
        let s = status(&d);
        assert!(s.warnings.contains(&code));
        assert_eq!(
            s.boot_check,
            Some(BootCheck {
                eligible: false,
                code: Some(boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED.into()),
                detail: Some(boot::NEXT_UPDATE_PINS.into()),
            })
        );
        d.stop().unwrap();
    }
    // The system brought back to its normal layout.
    e.seen.lock().unwrap().boot_finding = None;
    let d = e.start();
    let s = status(&d);
    assert!(!s.warnings.contains(&code));
    assert_eq!(s.boot_check.map(|b| b.eligible), Some(true));
    d.stop().unwrap();
}

#[test]
fn a_finding_at_submit_stores_a_hand_off_and_logs_its_codes() {
    let e = env("boot-submit");
    e.seen.lock().unwrap().boot_class = vec![("openssl".into(), boot::BOOT_PATH)];
    let d = e.start();
    let host_id = status(&d).host_id;
    let bytes = procedure(&host_id, "pp-1", "openssl");
    let got = call::<_, pezate_ipc::Submitted>(
        &d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes.clone()).unwrap(),
            planner_audit_head: crate::tests::HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
    .unwrap();
    assert_eq!(got.stage, Some(pezate_ipc::Stage::HandOff));
    assert_eq!(got.reasons, [pezate_ipc::hand_off::OUTSIDE_RESTORE_SCOPE]);
    assert!(list(&d).is_empty(), "never a procedure to approve");
    // Approving it is refused before any signature is read.
    let err = call::<_, pezate_ipc::Empty>(
        &d,
        Kind::Admin,
        &AdminRequest::Approve {
            plan_id: "pp-1".into(),
            plan_hash: pezate_plan_model::hash_bytes(&bytes),
            txn_hash: None,
            signature: "sig".into(),
        },
    )
    .unwrap_err();
    assert_eq!(err.code, pezate_ipc::hand_off::HAND_OFF_NOT_APPROVABLE);
    assert_eq!(
        err.detail,
        pezate_ipc::hand_off::HAND_OFF_NOT_APPROVABLE_DETAIL
    );
    // Handed out as stored. Read as the exact bytes on the socket, whose
    // hash the audit line must hold.
    let answer = crate::tests::raw(
        &d.socket(Kind::Admin),
        &pezate_ipc::encode_request(&AdminRequest::HandOff {
            plan_id: "pp-1".into(),
        })
        .unwrap(),
    );
    let h = pezate_ipc::parse_response::<pezate_ipc::HandOffFetched>(&answer)
        .unwrap()
        .result
        .unwrap();
    assert_eq!(h.plan.as_bytes(), bytes.as_slice());
    assert_eq!(h.outside_scope, [boot::BOOT_PATH]);
    assert_eq!(status(&d).hand_offs[0].fetched, 1);
    d.stop().unwrap();
    assert!(events(&e, event_kind::PLAN_REFUSED).is_empty());
    assert!(events(&e, event_kind::PLAN_ACCEPTED).is_empty());
    let stored = events(&e, event_kind::HAND_OFF_STORED);
    let s = stored.last().unwrap();
    assert_eq!(s["plan_hash"], pezate_plan_model::hash_bytes(&bytes));
    assert_eq!(
        s["causes"],
        serde_json::json!([boot::BOOT_OUTSIDE_SNAPSHOT])
    );
    assert_eq!(s["outside_scope_count"], 1);
    // The class and package are not logged: they come from the
    // procedure and the host's file list, and are handed out instead.
    assert!(s.get("package").is_none() && s.get("class").is_none());
    let refused = events(&e, event_kind::REQUEST_REFUSED);
    assert_eq!(
        refused.last().unwrap()["code"],
        pezate_ipc::hand_off::HAND_OFF_NOT_APPROVABLE
    );
    let fetched = events(&e, event_kind::HAND_OFF_FETCHED);
    assert_eq!(fetched.len(), 1);
    let f = fetched.last().unwrap();
    assert_eq!(f["plan_hash"], pezate_plan_model::hash_bytes(&bytes));
    assert!(f["uid"].is_u64());
    assert_eq!(f["scripts"], serde_json::json!([]));
    // The hash of the exact answer handed over, from which the files
    // are built.
    assert_eq!(f["answer_sha256"], pezate_plan_model::hash_bytes(&answer));
    let want_keys = ["answer_sha256", "op", "plan_hash", "scripts", "uid"];
    let mut keys: Vec<&str> = f.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    keys.sort_unstable();
    assert_eq!(keys, want_keys);
    // Never a text of the procedure: not its bytes, not its package.
    let line = f.to_string();
    assert!(!line.contains("openssl"), "{line}");
    assert!(!line.contains(&h.plan), "{line}");
    assert!(!line.contains("\"steps\""), "{line}");
}

/// A boot-configuration finding at V1 keeps its fixed detail beside its
/// cause: in `status`, in the hand-off handed out and in the
/// `hand_off_stored` event (codes only, never a path).
#[test]
fn a_boot_finding_at_submit_logs_and_shows_its_fixed_detail() {
    let e = env("boot-detail");
    e.seen.lock().unwrap().boot_finding = Some(pezate_exec::BootFinding {
        code: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
        detail: boot::SWAPFILE_IN_ROOT,
    });
    let d = e.start();
    let host_id = status(&d).host_id;
    let bytes = procedure(&host_id, "pp-1", "libfoo");
    let got = call::<_, pezate_ipc::Submitted>(
        &d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes.clone()).unwrap(),
            planner_audit_head: crate::tests::HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
    .unwrap();
    assert_eq!(got.stage, Some(pezate_ipc::Stage::HandOff));
    let want = vec![pezate_ipc::CauseDetail {
        cause: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN.into(),
        detail: boot::SWAPFILE_IN_ROOT.into(),
    }];
    let s = status(&d);
    assert_eq!(s.hand_offs[0].causes, [boot::ROLLBACK_BOOT_CONFIG_UNKNOWN]);
    assert_eq!(s.hand_offs[0].details, want);
    let h = call::<_, pezate_ipc::HandOffFetched>(
        &d,
        Kind::Admin,
        &AdminRequest::HandOff {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    assert_eq!(h.details, want);
    d.stop().unwrap();
    let stored = events(&e, event_kind::HAND_OFF_STORED);
    let s = stored.last().unwrap();
    assert_eq!(
        s["causes"],
        serde_json::json!([boot::ROLLBACK_BOOT_CONFIG_UNKNOWN])
    );
    assert_eq!(
        s["details"],
        serde_json::json!([{
            "cause": boot::ROLLBACK_BOOT_CONFIG_UNKNOWN,
            "detail": boot::SWAPFILE_IN_ROOT,
        }])
    );
}

/// The daemon gives only the details of the executor's closed lists,
/// whatever the saved state holds.
#[test]
fn the_view_gives_only_details_of_the_closed_lists() {
    let h: crate::view::HandOffView = serde_json::from_value(serde_json::json!({
        "plan_id": "pp-1",
        "plan_hash": "sha256:00",
        "state": "stored",
        "reasons": ["restore_point_unavailable"],
        "causes": ["rollback_boot_config_unknown"],
        "details": [
            {"cause": "rollback_boot_config_unknown", "detail": "force_partuuid"},
            {"cause": "rollback_boot_config_unknown", "detail": "/etc/fstab"},
            {"cause": "rollback_ineffective_subvol_pinned", "detail": "cmdline"},
        ],
    }))
    .unwrap();
    let got = h.status();
    assert_eq!(
        got.details,
        [pezate_ipc::CauseDetail {
            cause: boot::ROLLBACK_BOOT_CONFIG_UNKNOWN.into(),
            detail: "force_partuuid".into(),
        }]
    );
}

/// The answer to a `submit` gate 1 finds at V1, byte for byte: a
/// hand-off whose reason is the restore point; `/` not at the top level
/// adds the fixed detail `next_update_pins` to its causes, so a client
/// can print the rolled-back host's lines.
#[test]
fn a_submit_for_root_not_top_level_carries_its_fixed_detail() {
    fn answer(tag: &str, finding: Option<pezate_exec::BootFinding>, pkg: &str) -> Vec<u8> {
        let e = env(tag);
        e.seen.lock().unwrap().boot_finding = finding;
        e.seen.lock().unwrap().boot_class = vec![("openssl".into(), boot::BOOT_PATH)];
        let d = e.start();
        let host_id = status(&d).host_id;
        let line = pezate_ipc::encode_request(&PlanRequest::Submit {
            plan: String::from_utf8(procedure(&host_id, "pp-1", pkg)).unwrap(),
            planner_audit_head: crate::tests::HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        })
        .unwrap();
        let out = crate::tests::raw(&d.socket(Kind::Plan), &line);
        d.stop().unwrap();
        out
    }
    assert_eq!(pezate_ipc::NEXT_UPDATE_PINS, "next_update_pins");
    assert_eq!(boot::NEXT_UPDATE_PINS, pezate_ipc::NEXT_UPDATE_PINS);
    let pinned = |detail| {
        Some(pezate_exec::BootFinding {
            code: boot::ROLLBACK_INEFFECTIVE_SUBVOL_PINNED,
            detail,
        })
    };
    // The stage, the reasons and the executor's causes (codes only):
    // never the detail's words.
    assert_eq!(
        answer("boot-reply-pins", pinned(boot::NEXT_UPDATE_PINS), "libfoo"),
        b"{\"v\":1,\"ok\":true,\"result\":{\"stage\":\"hand_off\",\"reasons\":[\"restore_point_unavailable\"],\"causes\":[\"rollback_ineffective_subvol_pinned\",\"next_update_pins\"]}}\n"
    );
    assert_eq!(
        answer("boot-reply-grub", pinned("default_grub"), "libfoo"),
        b"{\"v\":1,\"ok\":true,\"result\":{\"stage\":\"hand_off\",\"reasons\":[\"restore_point_unavailable\"],\"causes\":[\"rollback_ineffective_subvol_pinned\"]}}\n"
    );
    // Another gate 1 code: another reason.
    assert_eq!(
        answer("boot-reply-outside", None, "openssl"),
        b"{\"v\":1,\"ok\":true,\"result\":{\"stage\":\"hand_off\",\"reasons\":[\"outside_restore_scope\"],\"causes\":[\"boot_outside_snapshot\"]}}\n"
    );
    assert_eq!(pezate_ipc::REFUSED_DETAIL, "refused by the executor");
}

#[test]
fn a_refusal_at_show_makes_the_plan_invalid_and_is_logged_once() {
    let e = env("boot-show");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    // The package's files changed after V1.
    e.seen.lock().unwrap().boot_class = vec![("openssl".into(), boot::INITRAMFS_HOOK)];
    let err = call::<_, pezate_exec::Shown>(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap_err();
    assert_eq!(err.code, boot::BOOT_OUTSIDE_SNAPSHOT);
    let want = BootRefused {
        code: boot::BOOT_OUTSIDE_SNAPSHOT.into(),
        detail: Some(boot::TOP_LEVEL_BOOT.into()),
        class: Some(boot::INITRAMFS_HOOK.into()),
        package: Some("openssl".into()),
    };
    let p = list(&d).into_iter().find(|p| p.plan_id == "pp-1").unwrap();
    assert_eq!(p.state, State::Invalid);
    assert_eq!(p.reason.as_deref(), Some(boot::BOOT_OUTSIDE_SNAPSHOT));
    assert_eq!(p.boot_refusal, Some(want.clone()));
    assert_eq!(status(&d).plans[0].boot_refusal, Some(want.clone()));
    d.stop().unwrap();
    let changes: Vec<Value> = events(&e, event_kind::STATE_CHANGED)
        .into_iter()
        .filter(|c| c.get("boot_refusal").is_some())
        .collect();
    assert_eq!(changes.len(), 1, "{changes:?}");
    assert_eq!(changes[0]["to"], "invalid");
    assert_eq!(
        changes[0]["boot_refusal"],
        serde_json::to_value(&want).unwrap()
    );
    // Not the plan id.
    assert!(!changes[0].to_string().contains("pp-1"));

    // A state whose version 9 fields are not of their form is refused.
    let saved = e.saved();
    assert!(crate::audit::check_saved(&saved));
    let exec: Value = serde_json::from_str(saved.exec.as_deref().unwrap()).unwrap();
    let bad = |path: &[&str], v: Value| {
        let mut x = exec.clone();
        let mut at = &mut x["plans"][0];
        for k in path {
            at = &mut at[*k];
        }
        *at = v;
        let mut s = saved.clone();
        s.exec = Some(x.to_string());
        crate::audit::check_saved(&s)
    };
    assert!(!bad(&["boot_refusal", "package"], "bad\u{1b}name".into()));
    assert!(!bad(&["boot_refusal", "class"], "Not A Code".into()));
    assert!(!bad(&["kernel_release"], "../../etc".into()));
    assert!(bad(&["kernel_release"], "6.8.0-49-generic".into()));
}

#[test]
fn the_kernel_release_is_logged_once_with_the_mismatch() {
    use crate::view::{diff, Ctx, View};
    let h = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let view = |p: &Value| {
        View::parse(serde_json::json!({ "plans": [p] }).to_string().as_bytes()).unwrap()
    };
    let waiting = serde_json::json!({"proc": {"plan_id": "pp-1"}, "plan_hash": h, "state": "awaiting_reboot"});
    let mut after = waiting.clone();
    after["state"] = "needs_attention".into();
    after["reason"] = pezate_exec::ROLLBACK_KERNEL_MISMATCH.into();
    after["kernel_release"] = "6.8.0-49-generic".into();
    let events = diff(&view(&waiting), &view(&after), &Ctx::new("start"));
    let (name, data) = events.last().unwrap();
    assert_eq!(*name, event_kind::STATE_CHANGED);
    assert_eq!(data["reason"], "rollback_kernel_mismatch");
    assert_eq!(data["kernel_release"], "6.8.0-49-generic");
    assert_eq!(
        view(&after).listed()[0].kernel_release.as_deref(),
        Some("6.8.0-49-generic")
    );
    assert!(diff(&view(&after), &view(&after), &Ctx::new("run")).is_empty());
    // Not a plain release: left out.
    after["kernel_release"] = "../../etc".into();
    let events = diff(&view(&waiting), &view(&after), &Ctx::new("start"));
    assert!(events.last().unwrap().1.get("kernel_release").is_none());
    assert_eq!(view(&after).listed()[0].kernel_release, None);
}

/// A rejected hand-off is logged as such, then removed when a new one is
/// stored: only its hash and last state are logged then.
#[test]
fn a_rejected_hand_off_is_removed_when_a_new_one_comes() {
    let e = env("boot-removed");
    e.seen.lock().unwrap().boot_class = vec![("openssl".into(), boot::BOOT_PATH)];
    let d = e.start();
    let host_id = status(&d).host_id;
    let send = |id: &str| {
        call::<_, pezate_ipc::Submitted>(
            &d,
            Kind::Plan,
            &PlanRequest::Submit {
                plan: String::from_utf8(procedure(&host_id, id, "openssl")).unwrap(),
                planner_audit_head: crate::tests::HEAD.into(),
                scripts: vec![],
                config_sha256: None,
                planner_audit_genesis: None,
            },
        )
        .unwrap()
    };
    send("pp-1");
    let first = procedure(&host_id, "pp-1", "openssl");
    call::<_, pezate_ipc::Empty>(
        &d,
        Kind::Admin,
        &AdminRequest::Reject {
            plan_id: "pp-1".into(),
            reason: "not wanted".into(),
        },
    )
    .unwrap();
    assert_eq!(
        status(&d).hand_offs[0].state,
        pezate_ipc::HandOffState::Rejected
    );
    send("pp-2");
    let ids: Vec<String> = status(&d)
        .hand_offs
        .into_iter()
        .map(|h| h.plan_id)
        .collect();
    assert_eq!(ids, ["pp-2"]);
    d.stop().unwrap();
    let changed = events(&e, event_kind::HAND_OFF_STATE_CHANGED);
    assert_eq!(changed.last().unwrap()["to"], "rejected");
    let removed = events(&e, event_kind::HAND_OFF_REMOVED);
    assert_eq!(removed.len(), 1);
    let r = &removed[0];
    assert_eq!(r["plan_hash"], pezate_plan_model::hash_bytes(&first));
    assert_eq!(r["state"], "rejected");
    assert!(r.get("reason").is_none() && r.get("plan").is_none());
}

/// The room the executor keeps for hand-offs is a quarter of the largest
/// state file read back, so the daemon and the rollback helper can always
/// read the state hand-offs are stored in.
#[test]
fn the_room_for_hand_offs_is_well_inside_the_state_file_limit() {
    let room = u64::try_from(pezate_exec::MAX_STATE_FOR_HAND_OFF).unwrap();
    assert_eq!(room * 4, pezate_exec_host::state::MAX_STATE);
}

/// The room for the procedures is half the largest state file read back:
/// with the room for hand-offs (a quarter) a quarter is left for the
/// rest of the state and what the procedures record as they run.
#[test]
fn the_room_for_procedures_and_hand_offs_fits_the_state_file_limit() {
    let plans = u64::try_from(pezate_exec::MAX_STATE_FOR_PLANS).unwrap();
    let hand_offs = u64::try_from(pezate_exec::MAX_STATE_FOR_HAND_OFF).unwrap();
    let max = pezate_exec_host::state::MAX_STATE;
    assert_eq!(plans * 2, max);
    assert_eq!(plans + hand_offs + max / 4, max);
}

/// `hand_off` is refused, with a `request_refused` line naming the
/// operation and its code and no `hand_off_fetched`, for an id that is no
/// stored hand-off (unknown, or a procedure to approve), for a rejected
/// hand-off, and past its expiry (`expired`, then marked so). Nothing is
/// handed out and the fetch count does not move.
#[test]
fn a_refused_hand_off_is_logged_and_hands_out_nothing() {
    let e = env("hand-off-refused");
    e.seen.lock().unwrap().boot_class = vec![("openssl".into(), boot::BOOT_PATH)];
    let d = e.start();
    let host_id = status(&d).host_id;
    let send = |d: &crate::Daemon, id: &str, pkg: &str| {
        call::<_, pezate_ipc::Submitted>(
            d,
            Kind::Plan,
            &PlanRequest::Submit {
                plan: String::from_utf8(procedure(&host_id, id, pkg)).unwrap(),
                planner_audit_head: crate::tests::HEAD.into(),
                scripts: vec![],
                config_sha256: None,
                planner_audit_genesis: None,
            },
        )
        .unwrap()
    };
    let fetch = |d: &crate::Daemon, id: &str| {
        call::<_, pezate_ipc::HandOffFetched>(
            d,
            Kind::Admin,
            &AdminRequest::HandOff { plan_id: id.into() },
        )
        .unwrap_err()
        .code
    };
    // A procedure to approve, not a hand-off.
    submit(&d, "pp-1", "zlib1g");
    assert_eq!(list(&d).len(), 1);
    assert_eq!(fetch(&d, "pp-1"), pezate_ipc::hand_off::NOT_HAND_OFF);
    // No such id.
    assert_eq!(fetch(&d, "pp-9"), pezate_ipc::hand_off::NOT_HAND_OFF);
    // A rejected hand-off.
    assert_eq!(
        send(&d, "pp-2", "openssl").stage,
        Some(pezate_ipc::Stage::HandOff)
    );
    call::<_, pezate_ipc::Empty>(
        &d,
        Kind::Admin,
        &AdminRequest::Reject {
            plan_id: "pp-2".into(),
            reason: "not wanted".into(),
        },
    )
    .unwrap();
    assert_eq!(fetch(&d, "pp-2"), pezate_ipc::hand_off::NOT_HAND_OFF);
    d.stop().unwrap();
    // A stored hand-off past its expiry: `expired`, marked so and saved,
    // and `expired` again.
    let d = e.start();
    assert_eq!(
        send(&d, "pp-3", "openssl").stage,
        Some(pezate_ipc::Stage::HandOff)
    );
    e.seen.lock().unwrap().clock += 2 * 24 * 3600;
    assert_eq!(fetch(&d, "pp-3"), "expired");
    let s = status(&d);
    let h = s.hand_offs.iter().find(|h| h.plan_id == "pp-3").unwrap();
    assert_eq!(h.state, pezate_ipc::HandOffState::Expired);
    assert_eq!(h.fetched, 0);
    assert_eq!(fetch(&d, "pp-3"), "expired");
    d.stop().unwrap();
    assert!(events(&e, event_kind::HAND_OFF_FETCHED).is_empty());
    let refused: Vec<Value> = events(&e, event_kind::REQUEST_REFUSED)
        .into_iter()
        .filter(|r| r["op"] == "hand_off")
        .collect();
    let codes: Vec<&str> = refused
        .iter()
        .map(|r| r["code"].as_str().unwrap())
        .collect();
    assert!(
        codes.contains(&pezate_ipc::hand_off::NOT_HAND_OFF),
        "{codes:?}"
    );
    assert!(codes.contains(&"expired"), "{codes:?}");
    for r in &refused {
        assert!(r["uid"].is_u64());
        // Never the plan id.
        assert!(!r.to_string().contains("pp-"), "{r}");
    }
    let changed = events(&e, event_kind::HAND_OFF_STATE_CHANGED);
    assert!(changed.iter().any(|c| c["to"] == "expired"), "{changed:?}");
}

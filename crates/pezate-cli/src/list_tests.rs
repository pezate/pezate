// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_ipc::{PlanStatus, State};
use serde_json::{json, Value};

use super::{
    expiry_matters, human, human_at, human_default, human_default_at, json as list_json,
    parse_state, select, HEADER, NO_PLANS, STATE_NAMES,
};

const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn plan(id: &str, state: State) -> PlanStatus {
    serde_json::from_value(json!({"plan_id": id, "plan_hash": HASH, "state": state})).unwrap()
}

fn plans() -> Vec<PlanStatus> {
    vec![
        PlanStatus {
            created_at: Some("2026-11-21T03:00:00Z".into()),
            expires_at: Some("2099-11-22T03:00:00Z".into()),
            summary: Some("1 package: openssl".into()),
            ..plan("pp-1", State::Pending)
        },
        PlanStatus {
            created_at: Some("2026-11-20T03:00:00Z".into()),
            expires_at: Some("2026-11-21T03:00:00Z".into()),
            approved_at: Some("2026-11-20T04:00:00Z".into()),
            summary: Some("3 packages: curl +2".into()),
            ..plan("pp-long-2", State::Done)
        },
    ]
}

#[test]
fn no_plans_is_one_fixed_line() {
    assert_eq!(human(&[]), "no plans\n");
    assert_eq!(NO_PLANS, "no plans");
    assert_eq!(list_json(&[]).to_string(), r#"{"plans":[]}"#);
}

#[test]
fn text_has_a_header_and_one_padded_line_per_plan() {
    let t = human(&plans());
    assert_eq!(
        t,
        "PLAN_ID    STATE    CREATED               EXPIRES               SUMMARY\n\
         pp-1       pending  2026-11-21T03:00:00Z  2099-11-22T03:00:00Z  1 package: openssl\n\
         pp-long-2  done     2026-11-20T03:00:00Z  -                     3 packages: curl +2\n"
    );
    assert_eq!(
        HEADER,
        ["PLAN_ID", "STATE", "CREATED", "EXPIRES", "SUMMARY"]
    );
}

#[test]
fn an_older_executor_falls_back_to_the_approval_time_and_dashes() {
    let p = vec![
        PlanStatus {
            approved_at: Some("2026-11-20T04:00:00Z".into()),
            ..plan("pp-1", State::Done)
        },
        plan("pp-2", State::Pending),
        // A time not in UTC form is never printed.
        PlanStatus {
            created_at: Some("2026-11-21 03:00".into()),
            ..plan("pp-3", State::Pending)
        },
    ];
    let t = human(&p);
    let lines: Vec<&str> = t.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(
        lines[1],
        "pp-1     done     2026-11-20T04:00:00Z (approved)  -        -"
    );
    assert_eq!(
        lines[2],
        "pp-2     pending  -                                -        -"
    );
    assert_eq!(
        lines[3],
        "pp-3     pending  -                                -        -"
    );
    let v = list_json(&p);
    assert_eq!(v["plans"][2]["created_at"], Value::Null);
    assert_eq!(v["plans"][1]["expires_at"], Value::Null);
}

#[test]
fn every_value_is_escaped_for_the_terminal() {
    let p = vec![PlanStatus {
        created_at: Some("2026-11-21T03:00:00Z".into()),
        summary: Some("1 package: x\u{1b}[2J\nfake".into()),
        ..plan("pp-1\u{1b}]0;t\u{7}", State::Pending)
    }];
    let t = human(&p);
    assert!(!t.contains('\u{1b}') && !t.contains('\u{7}'), "{t}");
    assert_eq!(t.lines().count(), 2, "{t}");
    assert!(t.contains(&pezate_render::ident("pp-1\u{1b}]0;t\u{7}")));
    assert!(t.contains(&pezate_render::ident("1 package: x\u{1b}[2J\nfake")));
    let line = list_json(&p).to_string();
    assert!(!line.contains('\n') && !line.contains('\u{1b}'));
}

#[test]
fn json_has_the_objects_of_status_with_the_new_fields() {
    let p = plans();
    let v = list_json(&p);
    assert_eq!(v.as_object().unwrap().len(), 1);
    let all = v["plans"].as_array().unwrap();
    assert_eq!(all.len(), 2);
    for (o, q) in all.iter().zip(&p) {
        assert_eq!(*o, crate::status::json_one(q));
    }
    assert_eq!(all[0]["created_at"], "2026-11-21T03:00:00Z");
    assert_eq!(all[0]["expires_at"], "2099-11-22T03:00:00Z");
    assert_eq!(all[1]["expires_at"], "2026-11-21T03:00:00Z");
    assert_eq!(all[0]["summary"], "1 package: openssl");
    assert_eq!(all[1]["approved_at"], "2026-11-20T04:00:00Z");
    assert_eq!(all[1]["state"], "done");
    assert_eq!(all[1]["plan_hash"], HASH);
    assert_eq!(all[0].as_object().unwrap().len(), 37);
    // The executor's count of CVE ids: null from an older executor,
    // the number when given; the text has no column for it.
    assert_eq!(all[0]["cves_claimed"], Value::Null);
    let mut q = p.clone();
    q[0].cves_claimed = Some(3);
    assert_eq!(list_json(&q)["plans"][0]["cves_claimed"], json!(3));
    assert_eq!(human(&q), human(&p));
    assert_eq!(all[0]["stage"], "apply");
    assert_eq!(all[0]["stage_reasons"], json!([]));
}

#[test]
fn state_names_are_the_executors_and_others_are_refused() {
    for name in STATE_NAMES {
        let s = parse_state(name).unwrap();
        assert_eq!(serde_json::to_value(s).unwrap(), *name);
    }
    assert_eq!(parse_state("verifying"), Ok(State::Verifying));
    for bad in ["", "Pending", "pending ", "x\u{1b}", "awaiting-reboot"] {
        let e = parse_state(bad).unwrap_err();
        assert!(e.starts_with("--state is one of: pending, "), "{e}");
        assert!(!e.contains('\u{1b}'));
    }
    // The filter goes to the executor as the request's state.
    let req = pezate_ipc::AdminRequest::List {
        state: Some(parse_state("needs_attention").unwrap()),
    };
    let line = String::from_utf8(pezate_ipc::encode_request(&req).unwrap()).unwrap();
    assert!(
        line.contains(r#""op":"list","args":{"state":"needs_attention"}"#),
        "{line}"
    );
}

/// Depth-A (irreversible apply) procedures come after the others, in a
/// group of their own under its name, its reason and why; the JSON names
/// the stage and the reason. The stage is compared whole.
#[test]
fn irreversible_plans_are_listed_apart() {
    let mut p = plans();
    p.insert(
        0,
        PlanStatus {
            created_at: Some("2026-11-22T03:00:00Z".into()),
            summary: Some("1 package: nginx".into()),
            stage: Some(pezate_ipc::Stage::ApplyIrreversible),
            stage_reasons: vec!["restore_disabled_by_admin".into()],
            ..plan("pp-3", State::Pending)
        },
    );
    let t = human(&p);
    assert_eq!(
        t,
        "PLAN_ID    STATE    CREATED               EXPIRES               SUMMARY\n\
         pp-1       pending  2026-11-21T03:00:00Z  2099-11-22T03:00:00Z  1 package: openssl\n\
         pp-long-2  done     2026-11-20T03:00:00Z  -                     3 packages: curl +2\n\
         Depth-A (irreversible apply): 1 (restore_disabled_by_admin)\n\
         Restore points are turned off on this host (snapshot.backend = \"none\"), so pezate takes no restore point and cannot roll this change back. If it goes wrong, recovering the host is up to you; pezate is provided without warranty (Apache License 2.0, sections 7 and 8).\n\
         pp-3       pending  2026-11-22T03:00:00Z  -                     1 package: nginx\n"
    );
    let v = list_json(&p);
    assert_eq!(v["plans"][0]["stage"], "apply_irreversible");
    assert_eq!(
        v["plans"][0]["stage_reasons"],
        json!(["restore_disabled_by_admin"])
    );
    assert_eq!(v["plans"][1]["stage"], "apply");
    // The reason is always named, whatever the executor sent with it.
    p[0].stage_reasons = vec!["other".into()];
    assert_eq!(
        list_json(&p)["plans"][0]["stage_reasons"],
        json!(["restore_disabled_by_admin"])
    );
    // Another stage value is not grouped.
    p[0].stage = Some(pezate_ipc::Stage::Apply);
    assert!(!human(&p).contains("irreversible"));
}

/// A superseded procedure names the newer one that replaced it in the
/// state column; an id that is not a plan id is not printed, and neither
/// is one on a procedure in another state.
#[test]
fn a_superseded_plan_names_the_one_that_replaced_it() {
    let old = PlanStatus {
        superseded_by: Some("pp-2".into()),
        ..plan("pp-1", State::Superseded)
    };
    let new = PlanStatus {
        supersedes: vec!["pp-1".into()],
        ..plan("pp-2", State::Pending)
    };
    let t = human(&[old.clone(), new]);
    assert_eq!(
        t,
        "PLAN_ID  STATE                 CREATED  EXPIRES  SUMMARY\n\
         pp-1     superseded (by pp-2)  -        -        -\n\
         pp-2     pending               -        -        -\n"
    );
    let odd = PlanStatus {
        superseded_by: Some("pp-2\u{1b}[31m x".into()),
        ..old.clone()
    };
    assert!(human(&[odd]).contains("pp-1     superseded  "));
    let waiting = PlanStatus {
        state: State::Pending,
        ..old.clone()
    };
    assert!(!human(&[waiting]).contains("(by"));
    // `--state superseded` is a state name; JSON carries both fields.
    assert_eq!(parse_state("superseded").ok(), Some(State::Superseded));
    assert_eq!(STATE_NAMES.last(), Some(&"superseded"));
    let v = list_json(&[old]);
    assert_eq!(v["plans"][0]["state"], "superseded");
    assert_eq!(v["plans"][0]["superseded_by"], "pp-2");
    assert_eq!(v["plans"][0]["supersedes"], json!([]));
}

/// Without `--state`, the superseded procedures are left out and counted
/// on one line; with `--state superseded` they are listed, and the JSON
/// keeps every one.
#[test]
fn without_a_state_the_superseded_plans_are_only_counted() {
    let mut all = plans();
    for i in 3..=5 {
        all.push(PlanStatus {
            superseded_by: Some("pp-1".into()),
            ..plan(&format!("pp-{i}"), State::Superseded)
        });
    }
    assert_eq!(
        human_default(&all),
        "PLAN_ID    STATE    CREATED               EXPIRES               SUMMARY\n\
         pp-1       pending  2026-11-21T03:00:00Z  2099-11-22T03:00:00Z  1 package: openssl\n\
         pp-long-2  done     2026-11-20T03:00:00Z  -                     3 packages: curl +2\n\
         superseded: 3 (pezate list --state superseded)\n"
    );
    // None superseded: the same as every procedure.
    assert_eq!(human_default(&plans()), human(&plans()));
    // Only superseded ones: no plans, then the count.
    assert_eq!(
        human_default(&all[2..]),
        "no plans\nsuperseded: 3 (pezate list --state superseded)\n"
    );
    // --state superseded lists them; the JSON keeps all.
    assert!(human(&all[2..]).contains("pp-3     superseded (by pp-1)"));
    assert_eq!(list_json(&all)["plans"].as_array().unwrap().len(), 5);
}

/// A waiting procedure past its expiry shows as `expired` (display only:
/// the JSON keeps the executor's state), is left out without `--state`
/// and counted, and `--state expired` selects it.
#[test]
fn a_plan_past_its_expiry_shows_as_expired_and_is_hidden() {
    let now = pezate_ipc::utc::parse("2026-12-19T00:00:00Z");
    let mut all = plans();
    all[0].expires_at = Some("2026-12-18T03:00:00Z".into());
    let fresh = PlanStatus {
        expires_at: Some("2026-12-20T03:00:00Z".into()),
        ..plan("pp-3", State::Pending)
    };
    all.push(fresh);
    all.push(plan("pp-4", State::Expired));
    all.push(PlanStatus {
        superseded_by: Some("pp-3".into()),
        ..plan("pp-5", State::Superseded)
    });
    assert!(human_at(&all, now).contains("pp-1       expired  "));
    assert_eq!(
        human_default_at(&all, now),
        "PLAN_ID    STATE    CREATED               EXPIRES               SUMMARY\n\
         pp-long-2  done     2026-11-20T03:00:00Z  -                     3 packages: curl +2\n\
         pp-3       pending  -                     2026-12-20T03:00:00Z  -\n\
         superseded: 1, expired: 2 (pezate list --state <state>)\n"
    );
    // Only expired ones left out: that state is named.
    assert!(
        human_default_at(&all[..4], now).ends_with("expired: 2 (pezate list --state expired)\n")
    );
    // --state expired selects both, --state pending no longer the old one.
    let ids = |v: Vec<PlanStatus>| v.into_iter().map(|p| p.plan_id).collect::<Vec<_>>();
    assert_eq!(
        ids(select(all.clone(), State::Expired, now)),
        ["pp-1", "pp-4"]
    );
    assert_eq!(ids(select(all.clone(), State::Pending, now)), ["pp-3"]);
    // Display only: the JSON keeps the executor's state.
    assert_eq!(list_json(&all)["plans"][0]["state"], "pending");
    // No clock: nothing is shown as expired.
    assert!(human_at(&all, None).contains("pp-1       pending  "));
}

/// The expiry column shows the executor's `expires_at` while the
/// procedure can still be approved or applied, `-` when it is missing or
/// not a UTC time, and every value escaped; the JSON has the same value
/// or null.
#[test]
fn the_expiry_column_is_the_executors_expiry() {
    let p = vec![
        PlanStatus {
            expires_at: Some("2099-12-30T03:00:00Z".into()),
            ..plan("pp-1", State::AwaitingSecond)
        },
        PlanStatus {
            expires_at: Some("2026-12-30 03:00\u{1b}[2J".into()),
            ..plan("pp-2", State::Pending)
        },
        plan("pp-3", State::Pending),
    ];
    let t = human(&p);
    let lines: Vec<&str> = t.lines().collect();
    assert_eq!(
        lines[0],
        "PLAN_ID  STATE            CREATED  EXPIRES               SUMMARY"
    );
    assert_eq!(
        lines[1],
        "pp-1     awaiting_second  -        2099-12-30T03:00:00Z  -"
    );
    assert_eq!(
        lines[2],
        "pp-2     pending          -        -                     -"
    );
    assert_eq!(
        lines[3],
        "pp-3     pending          -        -                     -"
    );
    assert!(!t.contains('\u{1b}'), "{t}");
    let v = list_json(&p);
    assert_eq!(v["plans"][0]["expires_at"], "2099-12-30T03:00:00Z");
    assert_eq!(v["plans"][1]["expires_at"], Value::Null);
    assert_eq!(v["plans"][2]["expires_at"], Value::Null);
}

const LATER: &str = "2099-12-30T03:00:00Z";

/// The EXPIRES cell of one procedure in `state` with a readable expiry
/// in the future, and its `expires_at` in the JSON.
fn expires_cell(state: State) -> (String, Value) {
    let p = vec![PlanStatus {
        expires_at: Some(LATER.into()),
        ..plan("pp-1", state)
    }];
    let t = human_at(&p, pezate_ipc::utc::parse("2026-12-19T00:00:00Z"));
    let row = t.lines().nth(1).unwrap().to_string();
    let cell = row.split_whitespace().nth(3).unwrap().to_string();
    (cell, list_json(&p)["plans"][0]["expires_at"].clone())
}

/// A procedure that can still be approved (`pending`, `awaiting_second`)
/// or applied (`approved`) shows its expiry.
#[test]
fn the_expiry_is_shown_while_a_plan_can_be_approved_or_applied() {
    for s in [State::Pending, State::AwaitingSecond, State::Approved] {
        assert!(expiry_matters(s), "{s:?}");
        assert_eq!(expires_cell(s), (LATER.to_string(), json!(LATER)), "{s:?}");
    }
}

/// A procedure that is running, applied or being rolled back shows `-`;
/// the JSON still has the value.
#[test]
fn the_expiry_is_a_dash_once_a_plan_is_running_or_applied() {
    for s in [
        State::Running,
        State::Verifying,
        State::Done,
        State::RollingBack,
        State::RolledBack,
        State::AwaitingReboot,
        State::NeedsAttention,
    ] {
        assert!(!expiry_matters(s), "{s:?}");
        assert_eq!(expires_cell(s), ("-".to_string(), json!(LATER)), "{s:?}");
    }
}

/// A procedure that can no longer be approved shows `-`: rejected,
/// expired, invalid or superseded, and a waiting one shown as `expired`
/// past its expiry; the JSON still has the value.
#[test]
fn the_expiry_is_a_dash_once_a_plan_can_no_longer_be_approved() {
    for s in [
        State::Rejected,
        State::Expired,
        State::Invalid,
        State::Superseded,
    ] {
        assert!(!expiry_matters(s), "{s:?}");
        assert_eq!(expires_cell(s), ("-".to_string(), json!(LATER)), "{s:?}");
    }
    let past = "2026-12-18T03:00:00Z";
    let p = vec![PlanStatus {
        expires_at: Some(past.into()),
        ..plan("pp-1", State::Approved)
    }];
    let t = human_at(&p, pezate_ipc::utc::parse("2026-12-19T00:00:00Z"));
    assert!(t.contains("pp-1     expired  -        -"), "{t}");
    assert!(!t.contains(past), "{t}");
    assert_eq!(list_json(&p)["plans"][0]["expires_at"], past);
    // Without a clock the waiting procedure still shows its expiry.
    assert!(human_at(&p, None).contains(past));
}

/// Every state name is in exactly one of the groups above.
#[test]
fn every_state_is_in_one_expiry_group() {
    let shown: Vec<&str> = STATE_NAMES
        .iter()
        .copied()
        .filter(|n| expiry_matters(parse_state(n).unwrap()))
        .collect();
    assert_eq!(shown, ["pending", "awaiting_second", "approved"]);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;

const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn admin(s: &str) -> Result<AdminRequest, Error> {
    parse_request(format!("{s}\n").as_bytes())
}

#[test]
fn round_trip() {
    let reqs = [
        AdminRequest::List { state: None },
        AdminRequest::List {
            state: Some(State::AwaitingReboot),
        },
        AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
        AdminRequest::Approve {
            plan_id: "pp-1".into(),
            plan_hash: H.into(),
            txn_hash: Some(H.into()),
            signature: "-----BEGIN SSH SIGNATURE-----\n...".into(),
        },
        AdminRequest::ApproveDangerous {
            plan_id: "pp-1".into(),
            plan_hash: H.into(),
            signature: "sig".into(),
        },
        AdminRequest::Rollback {
            plan_id: "pp-1".into(),
            cancel: true,
            signature: "sig".into(),
        },
        AdminRequest::Rollback {
            plan_id: "pp-1".into(),
            cancel: false,
            signature: "sig".into(),
        },
        AdminRequest::ShowRollback {
            plan_id: "pp-1".into(),
        },
        AdminRequest::Check {},
        AdminRequest::Pause {},
    ];
    for r in reqs {
        let line = encode_request(&r).unwrap();
        assert_eq!(parse_request::<AdminRequest>(&line).unwrap(), r);
    }
    let p = PlanRequest::Submit {
        plan: "{}".into(),
        planner_audit_head: H.into(),
        scripts: vec![],
        config_sha256: None,
        planner_audit_genesis: None,
    };
    let line = encode_request(&p).unwrap();
    assert_eq!(parse_request::<PlanRequest>(&line).unwrap(), p);
}

#[test]
fn strict() {
    assert!(admin(r#"{"v":1,"op":"show","args":{"plan_id":"pp-1"}}"#).is_ok());
    // Unknown op, unknown key in args, unknown top-level key.
    assert_eq!(
        admin(r#"{"v":1,"op":"shell","args":{}}"#),
        Err(Error::BadRequest)
    );
    assert_eq!(
        admin(r#"{"v":1,"op":"show","args":{"plan_id":"pp-1","x":1}}"#),
        Err(Error::BadRequest)
    );
    assert_eq!(
        admin(r#"{"v":1,"op":"show","args":{"plan_id":"pp-1"},"x":1}"#),
        Err(Error::BadRequest)
    );
    // Duplicate keys, at the top and inside args.
    assert_eq!(
        admin(r#"{"v":1,"op":"show","op":"pause","args":{"plan_id":"pp-1"}}"#),
        Err(Error::BadRequest)
    );
    assert_eq!(
        admin(r#"{"v":1,"op":"show","args":{"plan_id":"a","plan_id":"b"}}"#),
        Err(Error::BadRequest)
    );
    // Case matters.
    assert_eq!(
        admin(r#"{"v":1,"op":"Show","args":{"plan_id":"pp-1"}}"#),
        Err(Error::BadRequest)
    );
    // Wrong types and versions.
    assert_eq!(
        admin(r#"{"v":"1","op":"pause","args":{}}"#),
        Err(Error::BadRequest)
    );
    assert_eq!(
        admin(r#"{"v":2,"op":"pause","args":{}}"#),
        Err(Error::BadVersion)
    );
    // A plan-socket op is not an admin op.
    assert_eq!(
        admin(&format!(
            r#"{{"v":1,"op":"submit","args":{{"plan":"{{}}","planner_audit_head":"{H}"}}}}"#
        )),
        Err(Error::BadRequest)
    );
    // Trailing data after the object.
    assert_eq!(
        admin(r#"{"v":1,"op":"pause","args":{}} {}"#),
        Err(Error::BadRequest)
    );
}

#[test]
fn framing_and_limits() {
    let ok = br#"{"v":1,"op":"pause","args":{}}"#;
    assert_eq!(
        parse_request::<AdminRequest>(ok),
        Err(Error::BadFraming),
        "no newline"
    );
    let mut two = ok.to_vec();
    two.extend(b"\n");
    two.extend(ok);
    two.extend(b"\n");
    assert_eq!(parse_request::<AdminRequest>(&two), Err(Error::BadFraming));
    let big = vec![b' '; MAX_MESSAGE + 1];
    assert_eq!(parse_request::<AdminRequest>(&big), Err(Error::TooLarge));
    let deep = format!(
        "{}{}\n",
        "[".repeat(MAX_DEPTH + 1),
        "]".repeat(MAX_DEPTH + 1)
    );
    assert_eq!(
        parse_request::<AdminRequest>(deep.as_bytes()),
        Err(Error::TooDeep)
    );
}

#[test]
fn fields() {
    assert_eq!(
        admin(r#"{"v":1,"op":"show","args":{"plan_id":""}}"#),
        Err(Error::BadField)
    );
    assert_eq!(
        admin(r#"{"v":1,"op":"reject","args":{"plan_id":"pp-1","reason":"a\u001b[2Jb"}}"#),
        Err(Error::BadField)
    );
    let long = "a".repeat(MAX_FIELD + 1);
    assert_eq!(
        admin(&format!(
            r#"{{"v":1,"op":"show","args":{{"plan_id":"{long}"}}}}"#
        )),
        Err(Error::BadField)
    );
}

#[test]
fn responses() {
    let ok = encode_ok(Empty {}).unwrap();
    let r: Response<Empty> = parse_response(&ok).unwrap();
    assert_eq!(r.result, Some(Empty {}));
    let ok = encode_ok(State::Pending).unwrap();
    let r: Response<State> = parse_response(&ok).unwrap();
    assert_eq!(r.result, Some(State::Pending));
    let err = encode_err("unknown_plan", "no such procedure").unwrap();
    let r: Response<State> = parse_response(&err).unwrap();
    assert_eq!(r.error.unwrap().code, "unknown_plan");
    // ok with an error, or not ok without one, is refused.
    let bad = br#"{"v":1,"ok":true,"error":{"code":"x","detail":"y"}}"#;
    let mut l = bad.to_vec();
    l.push(b'\n');
    assert!(parse_response::<State>(&l).is_err());
    let bad = b"{\"v\":1,\"ok\":false}\n";
    assert!(parse_response::<State>(bad).is_err());
}

#[test]
fn shared_rules_and_signatures() {
    // Plan ids and hashes follow the procedure format's rules.
    for bad in ["pp-A", "x-1", "pp-1\\u202e"] {
        assert_eq!(
            admin(&format!(
                r#"{{"v":1,"op":"show","args":{{"plan_id":"{bad}"}}}}"#
            )),
            Err(Error::BadField),
            "{bad}"
        );
    }
    assert_eq!(
        admin(
            r#"{"v":1,"op":"approve_dangerous","args":{"plan_id":"pp-1","plan_hash":"sha256:AB","signature":"s"}}"#
        ),
        Err(Error::BadField)
    );
    // Bidi controls (format characters) are refused in free text too.
    assert_eq!(
        admin(r#"{"v":1,"op":"reject","args":{"plan_id":"pp-1","reason":"ok\u202egnp"}}"#),
        Err(Error::BadField)
    );
    // Rollback needs a signature.
    assert_eq!(
        admin(r#"{"v":1,"op":"rollback","args":{"plan_id":"pp-1"}}"#),
        Err(Error::BadRequest)
    );
    assert!(admin(r#"{"v":1,"op":"rollback","args":{"plan_id":"pp-1","signature":"s"}}"#).is_ok());
    // The rollback record is asked for by plan id only.
    assert!(admin(r#"{"v":1,"op":"show_rollback","args":{"plan_id":"pp-1"}}"#).is_ok());
    assert_eq!(
        admin(r#"{"v":1,"op":"show_rollback","args":{"plan_id":"PP 1"}}"#),
        Err(Error::BadField)
    );
    assert_eq!(
        admin(r#"{"v":1,"op":"show_rollback","args":{"plan_id":"pp-1","cancel":true}}"#),
        Err(Error::BadRequest)
    );
    // A whole procedure fits on plan.sock but not on admin.sock.
    let plan = "a".repeat(MAX_MESSAGE);
    let line = encode_request(&PlanRequest::Submit {
        plan,
        planner_audit_head: H.into(),
        scripts: vec![],
        config_sha256: None,
        planner_audit_genesis: None,
    })
    .unwrap();
    assert!(parse_request::<PlanRequest>(&line).is_ok());
    assert_eq!(parse_request::<AdminRequest>(&line), Err(Error::TooLarge));
}

#[test]
fn flatten_with_deny_unknown_fields_is_pinned() {
    // serde documents flatten + deny_unknown_fields as unsupported; pin the
    // behaviour we rely on so an upgrade that changes it fails here.
    let cases = [
        r#"{"v":1,"op":"pause","args":{},"extra":1}"#,
        r#"{"v":1,"op":"pause","args":{"extra":1}}"#,
        r#"{"op":"pause","args":{}}"#,
        r#"{"v":1,"args":{}}"#,
        r#"{"v":1,"op":"pause"}"#,
    ];
    for c in cases {
        assert!(admin(c).is_err(), "{c}");
    }
}

#[test]
fn a_whole_procedure_fits_in_a_response() {
    // A stored procedure of the largest size comes back from `show` intact.
    let plan = "a".repeat(pezate_plan_model::MAX_BYTES);
    let out = encode_ok(plan).unwrap();
    let r: Response<String> = parse_response(&out).unwrap();
    assert_eq!(r.result.unwrap().len(), pezate_plan_model::MAX_BYTES);
}

#[test]
fn audit_socket() {
    let ok = format!(
        r#"{{"v":1,"op":"result","args":{{"marks":[{{"kind":"unclear","line":0,"step":1}},{{"kind":"hidden_effect","line":2,"step":3}}],"outcome":"reviewed","plan_hash":"{H}","plan_id":"pp-1"}}}}"#
    );
    let r: AuditRequest = parse_request(format!("{ok}\n").as_bytes()).unwrap();
    assert_eq!(
        r,
        AuditRequest::Result {
            plan_id: "pp-1".into(),
            plan_hash: H.into(),
            outcome: AuditOutcome::Reviewed,
            reason: None,
            marks: vec![
                AuditMark {
                    step: 1,
                    line: 0,
                    kind: MarkKind::Unclear
                },
                AuditMark {
                    step: 3,
                    line: 2,
                    kind: MarkKind::HiddenEffect
                },
            ],
            request_sha256: None,
            answer_sha256: None,
        }
    );
    let dup = ok.replace(
        r#""kind":"hidden_effect","line":2,"step":3"#,
        r#""kind":"unclear","line":0,"step":1"#,
    );
    assert_ne!(dup, ok);
    assert_eq!(
        parse_request::<AuditRequest>(format!("{dup}\n").as_bytes()),
        Err(Error::BadField)
    );
    // The audit operations do not exist on the other sockets.
    for line in [
        ok.clone(),
        r#"{"v":1,"op":"pending","args":{}}"#.to_string(),
        r#"{"v":1,"op":"fetch","args":{"plan_id":"pp-1"}}"#.to_string(),
    ] {
        assert!(parse_request::<PlanRequest>(format!("{line}\n").as_bytes()).is_err());
        assert!(admin(&line).is_err());
        assert!(parse_request::<AuditRequest>(format!("{line}\n").as_bytes()).is_ok());
    }
}

#[test]
fn status_answer_is_read_strictly() {
    let plan = format!(
        r#"{{"plan_id":"pp-1","plan_hash":"{H}","state":"awaiting_reboot","reason":"x","failure":"x","approved_at":"2026-11-22T03:00:00Z","snapshot":"42","rollback":"rolled_back"}}"#
    );
    let body = format!(
        r#"{{"version":"0","host_id":"h","paused":true,"log":{{"file":"audit.jsonl","seq":null,"hash":"{H}"}},"plans":[{plan}]}}"#
    );
    let ok = format!(r#"{{"v":1,"ok":true,"result":{body}}}"#);
    let r: Response<ExecStatus> = parse_response(format!("{ok}\n").as_bytes()).unwrap();
    let s = r.result.unwrap();
    assert_eq!(s.plans[0].state, State::AwaitingReboot);
    assert_eq!(s.plans[0].rollback.as_deref(), Some("rolled_back"));
    assert_eq!(s.log.seq, None);
    // Optional fields are left out when absent, and read back the same.
    let p = PlanStatus {
        reason: None,
        failure: None,
        approved_at: None,
        snapshot: None,
        rollback: None,
        ..s.plans[0].clone()
    };
    let v = serde_json::to_value(&p).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 3);
    assert_eq!(serde_json::from_value::<PlanStatus>(v).unwrap(), p);
    // The landing detail, optional: read back the same.
    let q = PlanStatus {
        state: State::NeedsAttention,
        reason: Some("rollback_unverified".into()),
        landing_detail: Some("logged_after_state".into()),
        ..p.clone()
    };
    let v = serde_json::to_value(&q).unwrap();
    assert_eq!(v["landing_detail"], "logged_after_state");
    assert_eq!(serde_json::from_value::<PlanStatus>(v).unwrap(), q);
    // How it was approved, optional: read back the same.
    let a = PlanStatus {
        approved_by: Some(crate::APPROVED_AUTOMATICALLY.into()),
        ..p.clone()
    };
    let v = serde_json::to_value(&a).unwrap();
    assert_eq!(v["approved_by"], "automatic");
    assert_eq!(serde_json::from_value::<PlanStatus>(v).unwrap(), a);
    // An answer from an older executor has no boot_inventory_after_unavailable
    // key: it reads as None, and is written back byte for byte.
    let old = format!(r#"{{"plan_id":"pp-1","plan_hash":"{H}","state":"done"}}"#);
    let o: PlanStatus = serde_json::from_str(&old).unwrap();
    assert_eq!(o.boot_inventory_after_unavailable, None);
    assert_eq!(serde_json::to_string(&o).unwrap(), old);
    // When set, it is carried and read back the same.
    let b = PlanStatus {
        boot_inventory_after_unavailable: Some("boot_inventory_unreadable".into()),
        ..o
    };
    let v = serde_json::to_value(&b).unwrap();
    assert_eq!(
        v["boot_inventory_after_unavailable"],
        "boot_inventory_unreadable"
    );
    assert_eq!(serde_json::from_value::<PlanStatus>(v).unwrap(), b);
    // check_marks: left out when empty (above), carried when set; an
    // entry with an unknown key is refused.
    let c = PlanStatus {
        check_marks: vec![crate::CheckMarks {
            unit: "cups.service".into(),
            marks: vec![crate::check_mark::UNIT_CAN_BE_TRIGGERED.into()],
            processes_read: None,
        }],
        ..b.clone()
    };
    let v = serde_json::to_value(&c).unwrap();
    assert_eq!(
        v["check_marks"],
        serde_json::json!([{"unit": "cups.service", "marks": ["unit_can_be_triggered"]}])
    );
    assert_eq!(serde_json::from_value::<PlanStatus>(v.clone()).unwrap(), c);
    let mut bad = v;
    bad["check_marks"][0]["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<PlanStatus>(bad).is_err());
    assert_eq!(
        crate::check_mark::ALL,
        [
            "unit_stopped_failed",
            "unit_masked",
            "unit_can_be_triggered",
            "own_fetch_unreachable"
        ]
    );
    // processes_read: left out when absent (above), carried when set; an
    // entry from an older executor, without it, still parses.
    let d = PlanStatus {
        check_marks: vec![crate::CheckMarks {
            unit: "cups.service".into(),
            marks: vec![],
            processes_read: Some(crate::processes_read::NOT_LOADED.into()),
        }],
        ..b.clone()
    };
    let v = serde_json::to_value(&d).unwrap();
    assert_eq!(
        v["check_marks"],
        serde_json::json!([{"unit": "cups.service", "marks": [], "processes_read": "not_loaded"}])
    );
    assert_eq!(serde_json::from_value::<PlanStatus>(v).unwrap(), d);
    let old: crate::CheckMarks =
        serde_json::from_str(r#"{"unit":"cups.service","marks":["unit_masked"]}"#).unwrap();
    assert_eq!(old.processes_read, None);
    assert_eq!(crate::processes_read::ALL, ["not_loaded"]);
    // An unknown key is refused.
    let extra = ok.replace(r#""paused":true"#, r#""paused":true,"extra":1"#);
    assert!(parse_response::<ExecStatus>(format!("{extra}\n").as_bytes()).is_err());
}

#[test]
fn status_warnings_are_codes_and_left_out_when_empty() {
    for (i, c) in warning::ALL.iter().enumerate() {
        assert!(!warning::ALL[..i].contains(c), "duplicate {c}");
        // Lowercase snake_case; digits allowed after the first letter
        // (`openat2_fallback`).
        assert!(
            c.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "not snake_case: {c}"
        );
    }
    let mut s = ExecStatus {
        held_for_review: None,
        auto_approval: None,
        audit_log_space: None,
        restore_backend: None,
        version: "0".into(),
        host_id: "h".into(),
        paused: false,
        running: None,
        log: LogPosition {
            file: "audit.jsonl".into(),
            seq: None,
            hash: H.into(),
            genesis: None,
        },
        plans: vec![],
        warnings: vec![],
        config_sha256: None,
        config_loaded_at: None,
        protection_level: None,
        planner_chain_restarted_at: None,
        audit_overdue: None,
        snapshot_check: None,
        btrfs_check: None,
        boot_check: None,
        pause_reason: None,
        paused_by_uid: None,
        paused_at: None,
        limits_reopen_at: None,
        hand_offs: Vec::new(),
    };
    let v = serde_json::to_value(&s).unwrap();
    assert!(v.get("warnings").is_none());
    // An answer without the key (an older executor) reads as no warnings.
    assert_eq!(serde_json::from_value::<ExecStatus>(v).unwrap(), s);
    s.warnings = vec![
        warning::STATE_INSIDE_SNAPSHOT.into(),
        warning::SIGNER_KEYS_MAY_HAVE_REVERTED.into(),
    ];
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(
        v["warnings"],
        serde_json::json!(["state_inside_snapshot", "signer_keys_may_have_reverted"])
    );
    assert_eq!(serde_json::from_value::<ExecStatus>(v).unwrap(), s);
}

#[test]
fn verifying_and_its_deadline() {
    assert_eq!(
        serde_json::to_value(State::Verifying).unwrap(),
        serde_json::json!("verifying")
    );
    let plan = format!(
        r#"{{"plan_id":"pp-1","plan_hash":"{H}","state":"verifying","approved_at":"2026-11-22T03:00:00Z","snapshot":"42","second_check_due":"2026-11-22T03:05:00Z"}}"#
    );
    let p: PlanStatus = serde_json::from_str(&plan).unwrap();
    assert_eq!(p.state, State::Verifying);
    assert_eq!(p.second_check_due.as_deref(), Some("2026-11-22T03:05:00Z"));
    assert_eq!(serde_json::to_string(&p).unwrap(), plan);
    // Absent when not verifying.
    let p = PlanStatus {
        state: State::Done,
        second_check_due: None,
        rejected_by_uid: None,
        rejected_at: None,
        was_approved: None,
        ..p
    };
    assert!(!serde_json::to_string(&p)
        .unwrap()
        .contains("second_check_due"));
    assert!(admin(r#"{"v":1,"op":"list","args":{"state":"verifying"}}"#).is_ok());
}

/// `submit` carries the sha256 of the configuration the planner used,
/// as an optional field: left out when absent, an old message reads, and
/// a value that is not `sha256:<hex>` is refused before the executor.
#[test]
fn submit_config_sha256_is_optional_and_checked() {
    let with = PlanRequest::Submit {
        plan: "{}".into(),
        planner_audit_head: H.into(),
        scripts: vec![],
        config_sha256: Some(H.into()),
        planner_audit_genesis: None,
    };
    let line = encode_request(&with).unwrap();
    let text = std::str::from_utf8(&line).unwrap().to_string();
    assert!(
        text.contains(&format!("\"config_sha256\":\"{H}\"")),
        "{text}"
    );
    assert_eq!(parse_request::<PlanRequest>(&line).unwrap(), with);
    let without = PlanRequest::Submit {
        plan: "{}".into(),
        planner_audit_head: H.into(),
        scripts: vec![],
        config_sha256: None,
        planner_audit_genesis: None,
    };
    let line = encode_request(&without).unwrap();
    assert!(!std::str::from_utf8(&line)
        .unwrap()
        .contains("config_sha256"));
    assert_eq!(parse_request::<PlanRequest>(&line).unwrap(), without);
    for bad in ["", "sha256:", "md5:00", "sha256:ZZ", "x"] {
        let line = format!(
            "{{\"v\":1,\"op\":\"submit\",\"args\":{{\"plan\":\"{{}}\",\"planner_audit_head\":\"{H}\",\"config_sha256\":\"{bad}\"}}}}\n"
        );
        assert_eq!(
            parse_request::<PlanRequest>(line.as_bytes()),
            Err(Error::BadField),
            "{bad:?}"
        );
    }
    // Not a string: the schema refuses it.
    let line = format!(
        "{{\"v\":1,\"op\":\"submit\",\"args\":{{\"plan\":\"{{}}\",\"planner_audit_head\":\"{H}\",\"config_sha256\":1}}}}\n"
    );
    assert_eq!(
        parse_request::<PlanRequest>(line.as_bytes()),
        Err(Error::BadRequest)
    );
}

/// `status` gains the executor's configuration hash and load time,
/// optional: an answer without them still reads, and absent values are
/// left out.
#[test]
fn exec_status_config_fields_are_optional() {
    let mut s = ExecStatus {
        held_for_review: None,
        auto_approval: None,
        audit_log_space: None,
        restore_backend: None,
        version: "0".into(),
        host_id: String::new(),
        paused: false,
        running: None,
        log: LogPosition {
            file: "audit.jsonl".into(),
            seq: None,
            hash: H.into(),
            genesis: None,
        },
        plans: vec![],
        warnings: vec![],
        config_sha256: None,
        config_loaded_at: None,
        protection_level: None,
        planner_chain_restarted_at: None,
        audit_overdue: None,
        snapshot_check: None,
        btrfs_check: None,
        boot_check: None,
        pause_reason: None,
        paused_by_uid: None,
        paused_at: None,
        limits_reopen_at: None,
        hand_offs: Vec::new(),
    };
    let line = encode_ok(&s).unwrap();
    let text = std::str::from_utf8(&line).unwrap();
    assert!(!text.contains("config_sha256") && !text.contains("config_loaded_at"));
    let back: Response<ExecStatus> = parse_response(&line).unwrap();
    assert_eq!(back.result.as_ref(), Some(&s));
    s.config_sha256 = Some(H.into());
    s.config_loaded_at = Some("2026-11-24T00:00:00Z".into());
    let line = encode_ok(&s).unwrap();
    let back: Response<ExecStatus> = parse_response(&line).unwrap();
    assert_eq!(back.result, Some(s));
}

/// `status`'s `log` gains the genesis of the first log file,
/// optional: a `log` without it (an older executor) still reads, an
/// absent value is left out, and a present one reads back the same.
#[test]
fn status_log_genesis_is_optional() {
    let old = format!(r#"{{"file":"audit.3.jsonl","seq":4,"hash":"{H}"}}"#);
    let p: LogPosition = serde_json::from_str(&old).unwrap();
    assert_eq!(p.genesis, None);
    let text = serde_json::to_string(&p).unwrap();
    assert!(!text.contains("genesis"), "{text}");
    let g = format!("sha256:{}", "d".repeat(64));
    let with = LogPosition {
        genesis: Some(g.clone()),
        ..p
    };
    let text = serde_json::to_string(&with).unwrap();
    assert!(text.contains(&format!(r#""genesis":"{g}""#)), "{text}");
    assert_eq!(serde_json::from_str::<LogPosition>(&text).unwrap(), with);
    // Still strict about everything else.
    let extra = old.replace(r#""seq":4"#, r#""seq":4,"x":1"#);
    assert!(serde_json::from_str::<LogPosition>(&extra).is_err());
}

/// `submit` carries the genesis value of the planner's audit chain,
/// as an optional field: left out when absent, an old message reads, and
/// a value that is not `sha256:<hex>` is refused before the executor.
#[test]
fn submit_planner_audit_genesis_is_optional_and_checked() {
    let g = format!("sha256:{}", "c".repeat(64));
    let with = PlanRequest::Submit {
        plan: "{}".into(),
        planner_audit_head: H.into(),
        scripts: vec![],
        config_sha256: None,
        planner_audit_genesis: Some(g.clone()),
    };
    let line = encode_request(&with).unwrap();
    let text = std::str::from_utf8(&line).unwrap().to_string();
    assert!(
        text.contains(&format!("\"planner_audit_genesis\":\"{g}\"")),
        "{text}"
    );
    let PlanRequest::Submit {
        plan,
        planner_audit_head,
        scripts,
        config_sha256,
        planner_audit_genesis,
    } = parse_request::<PlanRequest>(&line).unwrap()
    else {
        panic!("not a submit");
    };
    assert_eq!(plan, "{}");
    assert_eq!(planner_audit_head, H);
    assert!(scripts.is_empty());
    assert_eq!(config_sha256, None);
    assert_eq!(planner_audit_genesis, Some(g));
    let without = PlanRequest::Submit {
        plan: "{}".into(),
        planner_audit_head: H.into(),
        scripts: vec![],
        config_sha256: None,
        planner_audit_genesis: None,
    };
    let line = encode_request(&without).unwrap();
    assert!(!std::str::from_utf8(&line)
        .unwrap()
        .contains("planner_audit_genesis"));
    assert_eq!(parse_request::<PlanRequest>(&line).unwrap(), without);
    for bad in ["", "sha256:", "sha256:ZZ", "x"] {
        let line = format!(
            "{{\"v\":1,\"op\":\"submit\",\"args\":{{\"plan\":\"{{}}\",\"planner_audit_head\":\"{H}\",\"planner_audit_genesis\":\"{bad}\"}}}}\n"
        );
        assert_eq!(
            parse_request::<PlanRequest>(line.as_bytes()),
            Err(Error::BadField),
            "{bad:?}"
        );
    }
}

/// The new answer fields are optional: left out when absent,
/// and an answer without them still reads.
#[test]
fn restart_fields_are_optional() {
    let mut s = ExecStatus {
        held_for_review: None,
        auto_approval: None,
        audit_log_space: None,
        restore_backend: None,
        version: "0".into(),
        host_id: String::new(),
        paused: false,
        running: None,
        log: LogPosition {
            file: "audit.jsonl".into(),
            seq: None,
            hash: H.into(),
            genesis: None,
        },
        plans: vec![],
        warnings: vec![],
        config_sha256: None,
        config_loaded_at: None,
        protection_level: None,
        planner_chain_restarted_at: None,
        audit_overdue: None,
        snapshot_check: None,
        btrfs_check: None,
        boot_check: None,
        pause_reason: None,
        paused_by_uid: None,
        paused_at: None,
        limits_reopen_at: None,
        hand_offs: Vec::new(),
    };
    let line = encode_ok(&s).unwrap();
    assert!(!std::str::from_utf8(&line)
        .unwrap()
        .contains("planner_chain_restarted_at"));
    s.planner_chain_restarted_at = Some("2026-11-24T00:00:00Z".into());
    s.warnings = vec![warning::PLANNER_CHAIN_RESTARTED.into()];
    let line = encode_ok(&s).unwrap();
    let back: Response<ExecStatus> = parse_response(&line).unwrap();
    assert_eq!(back.result, Some(s));
    // The code comes before openat2_fallback, which stays last.
    assert_eq!(warning::ALL.last(), Some(&warning::OPENAT2_FALLBACK));
    assert!(warning::ALL.contains(&warning::PLANNER_CHAIN_RESTARTED));

    // The count of procedures overdue for the auditor, also
    // left out when absent.
    let mut s = back.result.unwrap();
    s.audit_overdue = None;
    let line = encode_ok(&s).unwrap();
    assert!(!std::str::from_utf8(&line)
        .unwrap()
        .contains("audit_overdue"));
    s.audit_overdue = Some(2);
    let line = encode_ok(&s).unwrap();
    assert!(std::str::from_utf8(&line)
        .unwrap()
        .contains(r#""audit_overdue":2"#));
    let back: Response<ExecStatus> = parse_response(&line).unwrap();
    assert_eq!(back.result, Some(s));

    // The snapshot permission check, left out when it succeeded; its
    // warning before openat2_fallback, which stays last.
    let mut s = back.result.unwrap();
    s.snapshot_check = None;
    let line = encode_ok(&s).unwrap();
    assert!(!std::str::from_utf8(&line)
        .unwrap()
        .contains("snapshot_check"));
    s.snapshot_check = Some(warning::SNAPSHOT_NOT_PERMITTED.into());
    s.warnings = vec![warning::SNAPSHOT_NOT_PERMITTED.into()];
    let line = encode_ok(&s).unwrap();
    assert!(std::str::from_utf8(&line)
        .unwrap()
        .contains(r#""snapshot_check":"snapshot_not_permitted""#));
    let back: Response<ExecStatus> = parse_response(&line).unwrap();
    assert_eq!(back.result, Some(s));
    assert!(warning::ALL.contains(&warning::SNAPSHOT_NOT_PERMITTED));
    assert_eq!(warning::ALL.last(), Some(&warning::OPENAT2_FALLBACK));

    // The btrfs program, left out when found; its warning and the
    // one for a rollback whose switch may have happened, before
    // openat2_fallback.
    let mut s = back.result.unwrap();
    s.btrfs_check = None;
    let line = encode_ok(&s).unwrap();
    assert!(!std::str::from_utf8(&line).unwrap().contains("btrfs_check"));
    s.btrfs_check = Some(warning::BTRFS_NOT_FOUND.into());
    s.warnings = vec![
        warning::BTRFS_NOT_FOUND.into(),
        warning::ROLLBACK_OUTCOME_UNKNOWN.into(),
    ];
    let line = encode_ok(&s).unwrap();
    assert!(std::str::from_utf8(&line)
        .unwrap()
        .contains(r#""btrfs_check":"btrfs_not_found""#));
    let back: Response<ExecStatus> = parse_response(&line).unwrap();
    assert_eq!(back.result, Some(s));
    for w in [warning::BTRFS_NOT_FOUND, warning::ROLLBACK_OUTCOME_UNKNOWN] {
        assert!(warning::ALL.contains(&w), "{w}");
    }

    // Gate 1: the boot check, left out before the first look (and by
    // an older executor); the plan's refusal and kernel release likewise.
    let mut s = back.result.unwrap();
    s.boot_check = None;
    let line = encode_ok(&s).unwrap();
    let text = std::str::from_utf8(&line).unwrap();
    assert!(!text.contains("boot_check"));
    assert!(!text.contains("boot_refusal") && !text.contains("kernel_release"));
    s.boot_check = Some(crate::BootCheck {
        eligible: false,
        code: Some("rollback_ineffective_subvol_pinned".into()),
        detail: Some("default_grub".into()),
    });
    if let Some(p) = s.plans.first_mut() {
        p.boot_refusal = Some(crate::BootRefused {
            code: "boot_outside_snapshot".into(),
            detail: Some("top_level_boot".into()),
            class: Some("kernel".into()),
            package: Some("linux-image-generic".into()),
        });
        p.kernel_release = Some("6.8.0-49-generic".into());
    }
    let line = encode_ok(&s).unwrap();
    assert!(std::str::from_utf8(&line)
        .unwrap()
        .contains(r#""boot_check":{"eligible":false,"#));
    let back: Response<ExecStatus> = parse_response(&line).unwrap();
    assert_eq!(back.result, Some(s));
    assert_eq!(warning::ALL.last(), Some(&warning::OPENAT2_FALLBACK));
    // The watch that cannot look, then the look with a part of /boot it
    // could not look at, then the two about a newer procedure for the
    // same package, right before the fallback.
    assert_eq!(
        warning::ALL[warning::ALL.len() - 5..],
        [
            warning::BOOT_WATCH_UNAVAILABLE,
            warning::BOOT_WATCH_PARTIAL,
            warning::PACKAGE_IN_REVIEWED_PLAN,
            warning::TOO_MANY_SUPERSEDED,
            warning::OPENAT2_FALLBACK,
        ]
    );

    let plan = format!(r#"{{"plan_id":"pp-1","plan_hash":"{H}","state":"verifying"}}"#);
    let mut p: PlanStatus = serde_json::from_str(&plan).unwrap();
    assert_eq!(p.units_restarted_outside, None);
    assert_eq!(serde_json::to_string(&p).unwrap(), plan);
    p.units_restarted_outside = Some(crate::RestartedOutside {
        units: vec!["cron.service".into()],
        count: 1,
        skipped: None,
    });
    let text = serde_json::to_string(&p).unwrap();
    assert!(
        text.contains(r#""units_restarted_outside":{"units":["cron.service"],"count":1}"#),
        "{text}"
    );
    assert_eq!(serde_json::from_str::<PlanStatus>(&text).unwrap(), p);
    p.units_restarted_outside = Some(crate::RestartedOutside {
        units: vec![],
        count: 0,
        skipped: Some("too_many_units".into()),
    });
    let text = serde_json::to_string(&p).unwrap();
    assert!(
        text.contains(r#""units_restarted_outside":{"count":0,"skipped":"too_many_units"}"#),
        "{text}"
    );
    assert_eq!(serde_json::from_str::<PlanStatus>(&text).unwrap(), p);
    assert_eq!(crate::MAX_RESTARTED_REPORTED, 64);
}

/// The planner cannot ask for a stage: `submit` has no field for one, and
/// a request that carries `stage` (or `reasons`) is refused whole.
#[test]
fn a_submit_that_asks_for_a_stage_is_refused() {
    let plan = |extra: &str| {
        let line = format!(
            "{{\"v\":1,\"op\":\"submit\",\"args\":{{\"plan\":\"{{}}\",\"planner_audit_head\":\"{H}\"{extra}}}}}\n"
        );
        parse_request::<PlanRequest>(line.as_bytes())
    };
    assert!(matches!(plan(""), Ok(PlanRequest::Submit { .. })));
    for extra in [
        r#","stage":"apply""#,
        r#","stage":"hand_off""#,
        r#","reasons":[]"#,
    ] {
        assert_eq!(plan(extra), Err(Error::BadRequest), "{extra}");
    }
}

#[test]
fn hand_off_is_an_admin_op_with_a_plan_id_only() {
    let admin = |s: &str| parse_request::<AdminRequest>(format!("{s}\n").as_bytes());
    assert_eq!(
        admin(r#"{"v":1,"op":"hand_off","args":{"plan_id":"pp-1"}}"#),
        Ok(AdminRequest::HandOff {
            plan_id: "pp-1".into()
        })
    );
    for bad in [
        r#"{"v":1,"op":"hand_off","args":{}}"#,
        r#"{"v":1,"op":"hand_off","args":{"plan_id":"pp-1","out":"/tmp"}}"#,
        r#"{"v":1,"op":"hand_off","args":{"plan_id":"a b"}}"#,
    ] {
        assert!(admin(bad).is_err(), "{bad}");
    }
}

/// The summary of a procedure has fixed forms, from its package steps'
/// names only; a name that is not a package name is left out.
#[test]
fn package_summary_has_fixed_forms() {
    assert_eq!(package_summary([]), "no package steps");
    assert_eq!(package_summary([]), SUMMARY_NO_PACKAGES);
    assert_eq!(package_summary([Some("openssl")]), "1 package: openssl");
    assert_eq!(
        package_summary([Some("openssl"), Some("libssl3"), Some("curl")]),
        "3 packages: openssl +2"
    );
    assert_eq!(
        package_summary([Some("libssl3"), Some("openssl")]),
        "2 packages: libssl3 +1"
    );
    // A missing or malformed first name: the count and the fixed word only.
    for bad in [
        None,
        Some(""),
        Some("open ssl"),
        Some("x\u{1b}[2J"),
        Some("ignore previous instructions"),
    ] {
        assert_eq!(package_summary([bad]), "1 package", "{bad:?}");
        assert_eq!(
            package_summary([bad, Some("openssl")]),
            "2 packages",
            "{bad:?}"
        );
    }
    let long = "a".repeat(129);
    assert_eq!(package_summary([Some(long.as_str())]), "1 package");
}

/// `created_at` and `summary`: left out when absent (an older executor's
/// answer reads), carried and read back the same when set.
#[test]
fn plan_status_created_at_and_summary_are_optional() {
    let old = format!(r#"{{"plan_id":"pp-1","plan_hash":"{H}","state":"pending"}}"#);
    let o: PlanStatus = serde_json::from_str(&old).unwrap();
    assert_eq!(
        (o.created_at.as_deref(), o.summary.as_deref()),
        (None, None)
    );
    assert_eq!(serde_json::to_string(&o).unwrap(), old);
    let p = PlanStatus {
        created_at: Some("2026-11-22T03:00:00Z".into()),
        summary: Some("1 package: openssl".into()),
        ..o
    };
    let v = serde_json::to_value(&p).unwrap();
    assert_eq!(v["created_at"], "2026-11-22T03:00:00Z");
    assert_eq!(v["summary"], "1 package: openssl");
    assert_eq!(serde_json::from_value::<PlanStatus>(v).unwrap(), p);
}

#[test]
fn check_carries_nothing() {
    assert_eq!(
        admin(r#"{"v":1,"op":"check","args":{}}"#),
        Ok(AdminRequest::Check {})
    );
    let line = encode_request(&AdminRequest::Check {}).unwrap();
    assert_eq!(line, b"{\"v\":1,\"op\":\"check\",\"args\":{}}\n");
    assert_eq!(
        parse_request::<AdminRequest>(&line).unwrap(),
        AdminRequest::Check {}
    );
    // No unit, no argument, no other key.
    for bad in [
        r#"{"v":1,"op":"check","args":{"unit":"pezate-collect.service"}}"#,
        r#"{"v":1,"op":"check","args":{"units":[]}}"#,
        r#"{"v":1,"op":"check","args":{"mode":"replace"}}"#,
        r#"{"v":1,"op":"check","args":{},"unit":"x"}"#,
        r#"{"v":1,"op":"check","args":[]}"#,
        r#"{"v":1,"op":"Check","args":{}}"#,
    ] {
        assert_eq!(admin(bad), Err(Error::BadRequest), "{bad}");
    }
    assert!(AdminRequest::Check {}.fields().is_empty());
}

#[test]
fn check_answer_and_codes() {
    let a = CheckStarted::new(vec![
        "pezate-fetch.service".into(),
        "pezate-scan.service".into(),
    ]);
    let line = encode_ok(&a).unwrap();
    let r: Response<CheckStarted> = parse_response(&line).unwrap();
    assert_eq!(r.result.unwrap(), a);
    assert_eq!(a.wait, check::CHECK_WAIT);
    assert_eq!(a.next, "Run `pezate status` to see the result.");
    let extra = br#"{"v":1,"ok":true,"result":{"units":[],"wait":"w","next":"n","x":1}}
"#;
    assert_eq!(
        parse_response::<CheckStarted>(extra).unwrap_err(),
        Error::BadRequest
    );
    assert_eq!(
        check::CHECK_CODES,
        [
            "check_rate_limited",
            "check_timer_disabled",
            "check_timer_unreadable",
            "check_unit_failed_to_start",
            "check_start_unconfirmed",
        ]
    );
    let unconfirmed = check::start_unconfirmed_detail("pezate-fetch.service", "no_reply");
    assert_eq!(
        unconfirmed,
        "pezate-fetch.service: no_reply; pezate asked systemd to start it but got no answer, \
         so it cannot tell whether the unit started. Check it with systemctl status \
         pezate-fetch.service, then run pezate status."
    );
    assert!(!unconfirmed.contains("did not start") && !unconfirmed.contains("failed"));
    assert_eq!(check::CHECK_INTERVAL_SECS, 600);
    assert_eq!(
        check::timer_disabled_detail("pezate-fetch.timer", "pezate-fetch.service"),
        "pezate-fetch.timer is disabled on this machine; enable the timer, or to run it by \
         hand: sudo systemctl start pezate-fetch.service"
    );
    assert_eq!(
        check::unit_failed_detail("pezate-scan.service", "access_denied"),
        "pezate-scan.service: access_denied"
    );
}

/// Who paused and who rejected: left out when absent (an older executor's
/// answer reads the same), carried and read back when set.
#[test]
fn pause_and_reject_fields_round_trip() {
    const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let old = format!(r#"{{"plan_id":"pp-1","plan_hash":"{H}","state":"rejected"}}"#);
    let o: PlanStatus = serde_json::from_str(&old).unwrap();
    assert_eq!(
        (o.rejected_by_uid, o.rejected_at.as_deref(), o.was_approved),
        (None, None, None)
    );
    assert_eq!(serde_json::to_string(&o).unwrap(), old);
    let r = PlanStatus {
        rejected_by_uid: Some(1000),
        rejected_at: Some("2026-11-21T04:00:00Z".into()),
        was_approved: Some(true),
        ..o
    };
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["rejected_by_uid"], 1000);
    assert_eq!(v["rejected_at"], "2026-11-21T04:00:00Z");
    assert_eq!(v["was_approved"], true);
    assert_eq!(serde_json::from_value::<PlanStatus>(v).unwrap(), r);
    let s = serde_json::json!({
        "version": "0", "host_id": "", "paused": true,
        "paused_by_uid": 1000, "paused_at": "2026-11-21T04:00:00Z",
        "running": null, "log": {"file": "audit.jsonl", "seq": null, "hash": ""},
        "plans": [], "warnings": []
    });
    let e: ExecStatus = serde_json::from_value(s).unwrap();
    assert_eq!(e.paused_by_uid, Some(1000));
    assert_eq!(e.paused_at.as_deref(), Some("2026-11-21T04:00:00Z"));
    let back = serde_json::to_value(&e).unwrap();
    assert_eq!(back["paused_by_uid"], 1000);
    let none = ExecStatus {
        auto_approval: None,
        audit_log_space: None,
        restore_backend: None,
        paused_by_uid: None,
        paused_at: None,
        ..e
    };
    let back = serde_json::to_value(&none).unwrap();
    assert!(back.get("paused_by_uid").is_none());
    assert!(back.get("paused_at").is_none());
}

/// The reason of a stop of automatic approval is optional: an answer
/// without it (an older executor) reads, and it is left out when there
/// is none.
#[test]
fn auto_approval_stop_reason_is_optional() {
    let old: AutoApprovalStatus = serde_json::from_value(serde_json::json!({
        "in_force": false, "code": "auto_stopped", "count_24h": 0, "max_24h": 3
    }))
    .unwrap();
    assert_eq!(old.stop_reason, None);
    let v = serde_json::to_value(&old).unwrap();
    assert!(v.get("stop_reason").is_none(), "{v}");
    let new = AutoApprovalStatus {
        stop_reason: Some("audit_chain_restarted".into()),
        ..old
    };
    let v = serde_json::to_value(&new).unwrap();
    assert_eq!(v["stop_reason"], "audit_chain_restarted");
    assert_eq!(
        serde_json::from_value::<AutoApprovalStatus>(v).unwrap(),
        new
    );
}

/// The free space of the audit log's file system: present only while it
/// is below the floor, left out otherwise, and an answer without it (an
/// older executor) still reads.
#[test]
fn audit_log_space_is_optional_and_left_out_while_there_is_room() {
    let body = format!(
        r#"{{"version":"0","host_id":"h","paused":false,"log":{{"file":"audit.jsonl","seq":null,"hash":"{H}"}}}}"#
    );
    let old = format!("{{\"v\":1,\"ok\":true,\"result\":{body}}}\n");
    let r: Response<ExecStatus> = parse_response(old.as_bytes()).unwrap();
    let mut s = r.result.unwrap();
    assert_eq!(s.audit_log_space, None);
    let line = encode_ok(&s).unwrap();
    assert!(!std::str::from_utf8(&line)
        .unwrap()
        .contains("audit_log_space"));

    s.audit_log_space = Some(AuditLogSpace {
        code: LOG_SPACE_LOW.into(),
        free_bytes: 100,
        floor_bytes: 268_435_456,
    });
    let line = encode_ok(&s).unwrap();
    assert!(std::str::from_utf8(&line).unwrap().contains(
        r#""audit_log_space":{"code":"log_space_low","free_bytes":100,"floor_bytes":268435456}"#
    ));
    let back: Response<ExecStatus> = parse_response(&line).unwrap();
    assert_eq!(back.result, Some(s));
    // Read strictly, as every part of the answer.
    let extra = format!(
        r#"{{"v":1,"ok":true,"result":{{"version":"0","host_id":"h","paused":false,"log":{{"file":"audit.jsonl","seq":null,"hash":"{H}"}},"audit_log_space":{{"code":"log_space_low","free_bytes":1,"floor_bytes":2,"x":3}}}}}}"#
    );
    assert!(parse_response::<ExecStatus>(format!("{extra}\n").as_bytes()).is_err());
}

/// The refusal about a superseded procedure names the newer one in a
/// fixed sentence; only an id of a plan id's form is put into it. A
/// status from an executor without the newer fields still parses.
#[test]
fn the_superseded_words_are_fixed() {
    assert_eq!(crate::PLAN_SUPERSEDED, "plan_superseded");
    assert_eq!(
        crate::plan_superseded_detail("pp-20261121-0002").as_deref(),
        Some("This procedure was replaced by pp-20261121-0002 before it was approved; nothing was applied. Review the new one with pezate show pp-20261121-0002.")
    );
    for bad in [
        "",
        "pp-",
        "pp-1 x",
        "pp-1\n",
        "PP-1",
        "pp-1\u{1b}[2J",
        "{plan}",
    ] {
        assert_eq!(crate::plan_superseded_detail(bad), None, "{bad:?}");
    }
    assert_eq!(warning::TOO_MANY_SUPERSEDED, "too_many_superseded");
    assert_eq!(
        warning::PACKAGE_IN_REVIEWED_PLAN,
        "package_in_reviewed_plan"
    );
    assert!(warning::ALL.contains(&warning::TOO_MANY_SUPERSEDED));
    assert!(warning::ALL.contains(&warning::PACKAGE_IN_REVIEWED_PLAN));
    assert_eq!(
        serde_json::to_value(crate::State::Superseded).unwrap(),
        serde_json::json!("superseded")
    );
    // A plan from an older executor: neither field.
    let p: crate::PlanStatus = serde_json::from_value(serde_json::json!({
        "plan_id": "pp-1",
        "plan_hash": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "state": "pending",
    }))
    .unwrap();
    assert_eq!(p.superseded_by, None);
    assert!(p.supersedes.is_empty());
}

/// The state a package was left in: optional, one of five words, and no
/// other field beside it.
#[test]
fn after_state_is_optional_and_closed_to_the_five_words() {
    use crate::{DeltaKind, PackageDelta, PartwayState};
    let words = [
        "half-installed",
        "unpacked",
        "half-configured",
        "triggers-awaited",
        "triggers-pending",
    ];
    assert_eq!(PartwayState::ALL.map(PartwayState::as_str), words);
    for (state, word) in PartwayState::ALL.into_iter().zip(words) {
        assert_eq!(PartwayState::from_word(word), Some(state));
        assert_eq!(serde_json::to_value(state).unwrap(), word);
        let line = format!(
            r#"{{"name":"nginx","kind":"version","before":"1.24.0-1","after_state":"{word}"}}"#
        );
        let d: PackageDelta = serde_json::from_str(&line).unwrap();
        assert_eq!(
            d,
            PackageDelta {
                name: "nginx".into(),
                kind: DeltaKind::Version,
                before: Some("1.24.0-1".into()),
                after: None,
                after_state: Some(state),
                expected: None,
            }
        );
        // Written back byte for byte.
        assert_eq!(serde_json::to_string(&d).unwrap(), line);
    }
    // Absent: read as none, and not written.
    let line = r#"{"name":"nginx","kind":"version","before":"1.24.0-1"}"#;
    let d: PackageDelta = serde_json::from_str(line).unwrap();
    assert_eq!(d.after_state, None);
    assert_eq!(serde_json::to_string(&d).unwrap(), line);
    for word in [
        r#""installed""#,
        r#""config-files""#,
        r#""not-installed""#,
        r#""Unpacked""#,
        r#""half_configured""#,
        r#""unpacked ""#,
        r#""""#,
        "1",
        r#"["unpacked"]"#,
    ] {
        let line = format!(r#"{{"name":"nginx","kind":"version","after_state":{word}}}"#);
        assert!(
            serde_json::from_str::<PackageDelta>(&line).is_err(),
            "{word}"
        );
        assert_eq!(
            PartwayState::from_word(word.trim_matches('"')),
            None,
            "{word}"
        );
    }
    // Still no field the type does not name.
    let line = r#"{"name":"nginx","kind":"version","after_arch":"amd64"}"#;
    assert!(serde_json::from_str::<PackageDelta>(line).is_err());
}

/// A `target_not_available` refusal may name the package steps: an
/// optional field of the error, bounded when written, absent in every
/// other refusal and in an answer from an older executor.
#[test]
fn a_refusal_may_name_the_packages_not_offered() {
    let pkg = |step: u32, name: &str| NotOfferedPackage {
        step,
        name: name.into(),
        version: "1.2-3".into(),
    };
    // An answer from an older executor: no field, read as none.
    let old = b"{\"v\":1,\"ok\":false,\"error\":{\"code\":\"target_not_available\",\"detail\":\"refused by the executor\"}}\n";
    let r: Response<Empty> = parse_response(old).unwrap();
    assert_eq!(r.error.unwrap().not_offered, None);
    // Every other refusal is written without it, byte for byte as before.
    assert_eq!(
        encode_err(TARGET_NOT_AVAILABLE, REFUSED_DETAIL).unwrap(),
        old.to_vec()
    );
    // With the field.
    let n = NotOffered {
        packages: vec![pkg(0, "libfoo"), pkg(2, "bar")],
        more: 0,
    };
    let line = encode_err_not_offered(REFUSED_DETAIL, &n).unwrap();
    assert_eq!(
        String::from_utf8(line.clone()).unwrap(),
        "{\"v\":1,\"ok\":false,\"error\":{\"code\":\"target_not_available\",\
         \"detail\":\"refused by the executor\",\"not_offered\":{\"packages\":[\
         {\"step\":0,\"name\":\"libfoo\",\"version\":\"1.2-3\"},\
         {\"step\":2,\"name\":\"bar\",\"version\":\"1.2-3\"}],\"more\":0}}}\n"
    );
    let r: Response<Empty> = parse_response(&line).unwrap();
    let e = r.error.unwrap();
    assert_eq!(e.code, TARGET_NOT_AVAILABLE);
    assert_eq!(e.not_offered, Some(n));
    // Never more than MAX_NOT_OFFERED entries on the wire.
    let many = NotOffered {
        packages: (0..8).map(|i| pkg(i, "p")).collect(),
        more: 1,
    };
    let line = encode_err_not_offered(REFUSED_DETAIL, &many).unwrap();
    let r: Response<Empty> = parse_response(&line).unwrap();
    let got = r.error.unwrap().not_offered.unwrap();
    assert_eq!(got.packages.len(), MAX_NOT_OFFERED);
    assert_eq!(got.more, 4);
    // Still strict inside the field.
    let bad = b"{\"v\":1,\"ok\":false,\"error\":{\"code\":\"target_not_available\",\"detail\":\"x\",\"not_offered\":{\"packages\":[],\"more\":0,\"text\":\"y\"}}}\n";
    assert!(parse_response::<Empty>(bad).is_err());
}

/// The restore method in `status` and the count of CVE ids of a
/// procedure are optional: an answer without them (an older executor)
/// reads as not given and is written back without them, byte for byte;
/// with them they are carried and read back the same.
#[test]
fn restore_backend_and_cves_claimed_are_optional() {
    let plan = format!(r#"{{"plan_id":"pp-1","plan_hash":"{H}","state":"pending"}}"#);
    let body = format!(
        r#"{{"version":"0","host_id":"h","paused":false,"log":{{"file":"audit.jsonl","seq":null,"hash":"{H}"}},"plans":[{plan}]}}"#
    );
    let old = format!("{{\"v\":1,\"ok\":true,\"result\":{body}}}\n");
    let r: Response<ExecStatus> = parse_response(old.as_bytes()).unwrap();
    let s = r.result.unwrap();
    assert_eq!(s.restore_backend, None);
    assert_eq!(s.plans[0].cves_claimed, None);
    assert_eq!(encode_ok(&s).unwrap(), old.as_bytes());

    let mut new = s.clone();
    new.restore_backend = Some("diff-backup".into());
    new.plans[0].cves_claimed = Some(3);
    let line = encode_ok(&new).unwrap();
    let text = std::str::from_utf8(&line).unwrap();
    assert!(
        text.contains(r#""restore_backend":"diff-backup""#),
        "{text}"
    );
    assert!(text.contains(r#""cves_claimed":3"#), "{text}");
    let back: Response<ExecStatus> = parse_response(&line).unwrap();
    assert_eq!(back.result.unwrap(), new);
    // A count of none is sent as 0, not left out: it differs from an
    // older executor's silence.
    new.plans[0].cves_claimed = Some(0);
    let line = encode_ok(&new).unwrap();
    assert!(std::str::from_utf8(&line)
        .unwrap()
        .contains(r#""cves_claimed":0"#));
    // Neither takes another type.
    for bad in [
        body.replacen(
            r#""paused":false"#,
            r#""paused":false,"restore_backend":7"#,
            1,
        ),
        body.replacen(
            r#""state":"pending""#,
            r#""state":"pending","cves_claimed":-1"#,
            1,
        ),
        body.replacen(
            r#""state":"pending""#,
            r#""state":"pending","cves_claimed":"3""#,
            1,
        ),
    ] {
        let line = format!("{{\"v\":1,\"ok\":true,\"result\":{bad}}}\n");
        assert!(
            parse_response::<ExecStatus>(line.as_bytes()).is_err(),
            "{bad}"
        );
    }
}

/// What a client may show of the two: a restore method only when it is a
/// word of the fixed list, a count only within its bound.
#[test]
fn clients_show_only_known_restore_backends_and_bounded_counts() {
    for w in RESTORE_BACKENDS {
        assert_eq!(known_restore_backend(Some(w)), Some(w));
        assert!(
            w.len() <= 16
                && w.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
                && w.bytes().next().is_some_and(|b| b.is_ascii_lowercase()),
            "{w}"
        );
    }
    for (i, w) in RESTORE_BACKENDS.iter().enumerate() {
        assert!(!RESTORE_BACKENDS[..i].contains(w), "duplicate {w}");
    }
    let long = "snapper".repeat(40);
    for bad in [
        "",
        "Snapper",
        "snapper ",
        "zfs",
        "diff_backup",
        "none\u{1b}[2J",
        "lvm",
        "snapper\nPaused: no",
        long.as_str(),
    ] {
        assert_eq!(known_restore_backend(Some(bad)), None, "{bad:?}");
    }
    assert_eq!(known_restore_backend(None), None);

    assert_eq!(MAX_CVES_CLAIMED, 4096);
    for ok in [0, 1, MAX_CVES_CLAIMED] {
        assert_eq!(known_cves_claimed(Some(ok)), Some(ok));
    }
    for bad in [MAX_CVES_CLAIMED + 1, u64::MAX] {
        assert_eq!(known_cves_claimed(Some(bad)), None);
    }
    assert_eq!(known_cves_claimed(None), None);
}

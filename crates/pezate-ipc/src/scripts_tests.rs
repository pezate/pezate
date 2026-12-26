// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The scripts of `submit`: the field, its bounds, and the check against
//! the procedure.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use pezate_plan_model::{hash_bytes, DataRef, Procedure, ScriptStep, Step, LEVEL_B_CANON_VERSION};

use super::*;
use crate::{encode_request, parse_request, PlanRequest};

const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// A change to a procedure and its bundles.
type Change = dyn Fn(&mut Procedure, &mut Vec<ScriptBundle>);
/// A change to the bundles alone.
type Grow = dyn Fn(&mut Vec<ScriptBundle>);

fn bundle(step: u32, tag: &str) -> ScriptBundle {
    ScriptBundle {
        step,
        canon: format!("set -euo pipefail\ncat -- \"${{PEZATE_DATA}}/d1\"\n# {tag}\n"),
        data: vec![
            DataSection {
                name: "d1".into(),
                content: format!("first {tag}\n\tsecond \"quoted\" \\\n"),
            },
            DataSection {
                name: "d2".into(),
                content: format!("other {tag}\n"),
            },
        ],
        human: format!("#!/bin/bash\nset -euo pipefail\n# human {tag}\n"),
    }
}

fn step_of(b: &ScriptBundle) -> Step {
    Step::LevelB(ScriptStep {
        canon_version: LEVEL_B_CANON_VERSION.into(),
        canon_sha256: hash_bytes(b.canon.as_bytes()),
        canon_bytes: b.canon.len() as u64,
        human_sha256: hash_bytes(b.human.as_bytes()),
        human_bytes: b.human.len() as u64,
        data: b
            .data
            .iter()
            .map(|d| DataRef {
                name: d.name.clone(),
                sha256: hash_bytes(d.content.as_bytes()),
                bytes: d.content.len() as u64,
            })
            .collect(),
    })
}

/// A procedure with script steps at 1 and 3, and the bundles for them.
fn sample() -> (Procedure, Vec<ScriptBundle>) {
    let bundles = vec![bundle(1, "one"), bundle(3, "three")];
    let p = Procedure {
        schema: pezate_plan_model::SCHEMA.into(),
        plan_id: "pp-1".into(),
        host_id: "0".repeat(32),
        created_at: "2026-11-24T00:00:00Z".into(),
        expires_at: "2026-11-25T00:00:00Z".into(),
        inventory_hash: H.into(),
        steps: vec![
            Step::Snapshot {},
            step_of(&bundles[0]),
            Step::Snapshot {},
            step_of(&bundles[1]),
        ],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    (p, bundles)
}

fn step_mut(p: &mut Procedure, i: usize) -> &mut ScriptStep {
    match &mut p.steps[i] {
        Step::LevelB(s) => s,
        _ => panic!("not a script step"),
    }
}

fn code(p: &Procedure, b: &[ScriptBundle]) -> &'static str {
    verify_scripts(p, b).unwrap_err().code
}

#[test]
fn the_field_round_trips() {
    let (_, bundles) = sample();
    let req = PlanRequest::Submit {
        plan: "{}".into(),
        planner_audit_head: H.into(),
        scripts: bundles,
        config_sha256: None,
        planner_audit_genesis: None,
    };
    let line = encode_request(&req).unwrap();
    assert!(std::str::from_utf8(&line)
        .unwrap()
        .contains("\"scripts\":["));
    assert_eq!(parse_request::<PlanRequest>(&line).unwrap(), req);
    // Empty scripts are left out of the message.
    let plain = PlanRequest::Submit {
        plan: "{}".into(),
        planner_audit_head: H.into(),
        scripts: vec![],
        config_sha256: None,
        planner_audit_genesis: None,
    };
    let line = encode_request(&plain).unwrap();
    assert!(!std::str::from_utf8(&line).unwrap().contains("scripts"));
    assert_eq!(parse_request::<PlanRequest>(&line).unwrap(), plain);
}

#[test]
fn an_old_submit_without_the_field_still_reads() {
    let line = format!(
        "{{\"v\":1,\"op\":\"submit\",\"args\":{{\"plan\":\"{{}}\",\"planner_audit_head\":\"{H}\"}}}}\n"
    );
    let PlanRequest::Submit {
        scripts,
        config_sha256,
        planner_audit_genesis,
        ..
    } = parse_request::<PlanRequest>(line.as_bytes()).unwrap()
    else {
        panic!("not a submit");
    };
    assert!(scripts.is_empty());
    // Nor the configuration's hash: not compared then.
    assert_eq!(config_sha256, None);
    // Nor the planner's genesis: not compared then.
    assert_eq!(planner_audit_genesis, None);
}

#[test]
fn the_field_is_strict() {
    let parse = |scripts: &str| {
        let line = format!(
            "{{\"v\":1,\"op\":\"submit\",\"args\":{{\"plan\":\"{{}}\",\"planner_audit_head\":\"{H}\",\"scripts\":{scripts}}}}}\n"
        );
        parse_request::<PlanRequest>(line.as_bytes())
    };
    assert!(parse(r#"[{"step":1,"canon":"a\n","data":[],"human":"b\n"}]"#).is_ok());
    for bad in [
        r#"[{"step":1,"canon":"a\n","data":[],"human":"b\n","extra":1}]"#,
        r#"[{"step":1,"canon":"a\n","data":[{"name":"d1","content":"x","more":1}],"human":"b\n"}]"#,
        r#"[{"step":1,"canon":"a\n","canon":"c\n","data":[],"human":"b\n"}]"#,
        r#"[{"step":-1,"canon":"a\n","data":[],"human":"b\n"}]"#,
        r#"[{"step":1,"canon":"a\n","human":"b\n"}]"#,
        r#"{}"#,
    ] {
        assert_eq!(parse(bad), Err(crate::Error::BadRequest), "{bad}");
    }
    // Only printable ASCII, tab and newline.
    for bad in ["\"a\\r\\n\"", "\"\\u00e9\"", "\"\\u0000\"", "\"\\u202e\""] {
        let s = format!(r#"[{{"step":1,"canon":{bad},"data":[],"human":"b\n"}}]"#);
        assert_eq!(parse(&s), Err(crate::Error::BadField), "{bad}");
    }
}

#[test]
fn a_matching_bundle_is_verified() {
    let (p, b) = sample();
    verify_scripts(&p, &b).unwrap();
    // The order of the bundles does not matter.
    let rev: Vec<_> = b.iter().rev().cloned().collect();
    verify_scripts(&p, &rev).unwrap();
    // A procedure without script steps takes no bundles.
    let mut plain = p.clone();
    plain.steps.retain(|s| !matches!(s, Step::LevelB(_)));
    verify_scripts(&plain, &[]).unwrap();
}

/// `n` bytes of script text.
fn big(n: usize) -> String {
    "a".repeat(n - 1) + "\n"
}

/// Same length, other bytes: only the hash differs.
fn flip(s: &mut String) {
    let last = s.pop().unwrap();
    s.pop();
    s.push('X');
    s.push(last);
}

#[test]
fn each_mismatch_has_its_code() {
    let (p, b) = sample();
    let cases: Vec<(&str, Box<Change>)> = vec![
        (
            SCRIPT_CANON_SHA256_MISMATCH,
            Box::new(|_, b| flip(&mut b[1].canon)),
        ),
        (
            SCRIPT_CANON_BYTES_MISMATCH,
            Box::new(|p, _| step_mut(p, 3).canon_bytes += 1),
        ),
        (
            SCRIPT_CANON_BYTES_MISMATCH,
            Box::new(|_, b| b[1].canon.push('\n')),
        ),
        (
            SCRIPT_HUMAN_SHA256_MISMATCH,
            Box::new(|_, b| flip(&mut b[0].human)),
        ),
        (
            SCRIPT_HUMAN_BYTES_MISMATCH,
            Box::new(|p, _| step_mut(p, 1).human_bytes -= 1),
        ),
        (
            SCRIPT_DATA_NAME_MISMATCH,
            Box::new(|_, b| b[0].data[1].name = "d3".into()),
        ),
        (
            SCRIPT_DATA_NAME_MISMATCH,
            Box::new(|_, b| b[0].data.swap(0, 1)),
        ),
        (
            SCRIPT_DATA_SHA256_MISMATCH,
            Box::new(|_, b| flip(&mut b[1].data[0].content)),
        ),
        (
            SCRIPT_DATA_BYTES_MISMATCH,
            Box::new(|p, _| step_mut(p, 3).data[1].bytes += 1),
        ),
        (
            SCRIPT_DATA_BYTES_MISMATCH,
            Box::new(|_, b| b[1].data[1].content.clear()),
        ),
        (SCRIPT_DATA_MISSING, Box::new(|_, b| drop(b[0].data.pop()))),
        (
            SCRIPT_DATA_EXTRA,
            Box::new(|_, b| {
                b[0].data.push(DataSection {
                    name: "d3".into(),
                    content: "more\n".into(),
                })
            }),
        ),
    ];
    for (want, change) in cases {
        let (mut p, mut b) = (p.clone(), b.clone());
        change(&mut p, &mut b);
        let e = verify_scripts(&p, &b).unwrap_err();
        assert_eq!(e.code, want);
        assert!(e.step == Some(1) || e.step == Some(3), "{e}");
        assert!(SCRIPT_CODES.contains(&e.code));
    }
}

#[test]
fn missing_extra_and_duplicate_bundles() {
    let (p, b) = sample();
    assert_eq!(code(&p, &b[..1]), SCRIPT_BUNDLE_MISSING);
    assert_eq!(code(&p, &[]), SCRIPT_BUNDLE_MISSING);
    assert_eq!(verify_scripts(&p, &b[1..]).unwrap_err().step, Some(1));
    // A bundle for a step that is not a script step, or past the end.
    for at in [0, 2, 4, u32::MAX] {
        let mut extra = b.clone();
        extra.push(bundle(at, "x"));
        assert_eq!(code(&p, &extra), SCRIPT_BUNDLE_EXTRA, "{at}");
    }
    let mut plain = p.clone();
    plain.steps.retain(|s| !matches!(s, Step::LevelB(_)));
    assert_eq!(code(&plain, &b[..1]), SCRIPT_BUNDLE_EXTRA);
    // The same step twice, even with the same bytes.
    let mut dup = b.clone();
    dup.push(b[0].clone());
    assert_eq!(code(&p, &dup), SCRIPT_BUNDLE_DUPLICATE);
}

#[test]
fn over_size_is_refused() {
    use pezate_plan_model::{
        MAX_DATA_BYTES, MAX_DATA_SECTIONS, MAX_SCRIPT_BUNDLE_BYTES, MAX_SCRIPT_BYTES,
        MAX_SCRIPT_STEPS,
    };
    let (p, b) = sample();
    let cases: Vec<Box<Grow>> = vec![
        Box::new(|b| b[0].canon = big(MAX_SCRIPT_BYTES + 1)),
        Box::new(|b| b[1].human = big(MAX_SCRIPT_BYTES + 1)),
        Box::new(|b| b[0].data[0].content = big(MAX_DATA_BYTES + 1)),
        Box::new(|b| {
            b[0].data = (1..=MAX_DATA_SECTIONS + 1)
                .map(|k| DataSection {
                    name: format!("d{k}"),
                    content: String::new(),
                })
                .collect()
        }),
        Box::new(|b| {
            *b = (0..=MAX_SCRIPT_STEPS as u32)
                .map(|k| bundle(k, "n"))
                .collect()
        }),
        // Each part at its limit, but over the total.
        Box::new(|b| {
            let full = ScriptBundle {
                step: 0,
                canon: big(MAX_SCRIPT_BYTES),
                data: (1..=MAX_DATA_SECTIONS)
                    .map(|k| DataSection {
                        name: format!("d{k}"),
                        content: big(MAX_DATA_BYTES),
                    })
                    .collect(),
                human: big(MAX_SCRIPT_BYTES),
            };
            assert!(full.bytes() * 2 > MAX_SCRIPT_BUNDLE_BYTES);
            assert!(full.bytes() <= MAX_SCRIPT_BUNDLE_BYTES);
            *b = vec![full.clone(), ScriptBundle { step: 1, ..full }];
        }),
    ];
    for change in cases {
        let mut b = b.clone();
        change(&mut b);
        assert_eq!(code(&p, &b), SCRIPT_BUNDLE_TOO_LARGE);
        assert_eq!(check_bounds(&b).unwrap_err().code, SCRIPT_BUNDLE_TOO_LARGE);
        // The socket refuses it before the executor's logic.
        let line = encode_request(&PlanRequest::Submit {
            plan: "{}".into(),
            planner_audit_head: H.into(),
            scripts: b,
            config_sha256: None,
            planner_audit_genesis: None,
        });
        match line {
            Ok(line) => assert_eq!(
                parse_request::<PlanRequest>(&line),
                Err(crate::Error::TooLarge)
            ),
            Err(e) => assert_eq!(e, crate::Error::TooLarge),
        }
    }
    let mut bad = b.clone();
    bad[1].data[0].content.push('\r');
    assert_eq!(code(&p, &bad), SCRIPT_BUNDLE_BAD_TEXT);
}

#[test]
fn the_stored_form_reads_back_the_same_bytes() {
    let (_, b) = sample();
    let bytes = encode_scripts(&b).unwrap();
    assert_eq!(parse_scripts(&bytes).unwrap(), b);
    assert_eq!(
        encode_scripts(&parse_scripts(&bytes).unwrap()).unwrap(),
        bytes
    );
    assert_eq!(
        parse_scripts(&vec![b' '; MAX_STORED_SCRIPTS + 1]),
        Err(crate::Error::TooLarge)
    );
    assert_eq!(
        parse_scripts(br#"[{"step":1,"step":1,"canon":"","data":[],"human":""}]"#),
        Err(crate::Error::BadRequest)
    );
    // The largest bundles fit the stored form, even when every byte is
    // escaped.
    let worst = |n: usize| "\"".repeat(n);
    let full: Vec<ScriptBundle> = (0..pezate_plan_model::MAX_SCRIPT_STEPS as u32)
        .map(|k| ScriptBundle {
            step: k,
            canon: worst(pezate_plan_model::MAX_SCRIPT_BYTES),
            data: (1..=pezate_plan_model::MAX_DATA_SECTIONS)
                .map(|d| DataSection {
                    name: format!("d{d}"),
                    content: worst(pezate_plan_model::MAX_DATA_BYTES / 4),
                })
                .collect(),
            human: worst(pezate_plan_model::MAX_SCRIPT_BYTES / 2),
        })
        .collect();
    check_bounds(&full).unwrap();
    let bytes = encode_scripts(&full).unwrap();
    assert_eq!(parse_scripts(&bytes).unwrap(), full);
}

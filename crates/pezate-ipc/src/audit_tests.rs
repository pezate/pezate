// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{
    encode_ok, encode_request, parse_request, parse_response, AuditRequest, DataSection, Error,
    MAX_AUDIT_MARKS,
};

const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const H2: &str = "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

fn audit(s: &str) -> Result<AuditRequest, Error> {
    parse_request(format!("{s}\n").as_bytes())
}

fn mark(step: u32, line: u32, kind: MarkKind) -> AuditMark {
    AuditMark { step, line, kind }
}

fn result(outcome: AuditOutcome, reason: Option<NotReviewedReason>) -> AuditRequest {
    AuditRequest::Result {
        plan_id: "pp-1".into(),
        plan_hash: H.into(),
        outcome,
        reason,
        marks: vec![],
        request_sha256: None,
        answer_sha256: None,
    }
}

#[test]
fn every_request_round_trips() {
    let all_kinds = [
        MarkKind::WritesSensitive,
        MarkKind::SummaryMismatch,
        MarkKind::HiddenEffect,
        MarkKind::DataAsCode,
        MarkKind::Unclear,
        MarkKind::CanonMismatch,
        MarkKind::Unreadable,
    ];
    let mut reqs = vec![
        AuditRequest::Pending {},
        AuditRequest::Fetch {
            plan_id: "pp-1".into(),
        },
        AuditRequest::Result {
            plan_id: "pp-1".into(),
            plan_hash: H.into(),
            outcome: AuditOutcome::Reviewed,
            reason: None,
            marks: all_kinds
                .iter()
                .enumerate()
                .map(|(i, k)| mark(i as u32, i as u32, *k))
                .collect(),
            request_sha256: Some(H.into()),
            answer_sha256: Some(H2.into()),
        },
        result(AuditOutcome::NoLevelBSteps, None),
    ];
    for r in [
        NotReviewedReason::AiDisabled,
        NotReviewedReason::AiFailed,
        NotReviewedReason::AiAnswerRefused,
        NotReviewedReason::NoRecording,
    ] {
        reqs.push(result(AuditOutcome::NotReviewed, Some(r)));
    }
    for r in reqs {
        let line = encode_request(&r).unwrap();
        assert_eq!(parse_request::<AuditRequest>(&line).unwrap(), r);
    }
}

#[test]
fn codes_are_the_wire_names() {
    for o in [
        AuditOutcome::Reviewed,
        AuditOutcome::NoLevelBSteps,
        AuditOutcome::NotReviewed,
    ] {
        assert_eq!(serde_json::to_value(o).unwrap(), o.code());
    }
    for r in [
        NotReviewedReason::AiDisabled,
        NotReviewedReason::AiFailed,
        NotReviewedReason::AiAnswerRefused,
        NotReviewedReason::NoRecording,
    ] {
        assert_eq!(serde_json::to_value(r).unwrap(), r.code());
    }
    for k in [
        MarkKind::WritesSensitive,
        MarkKind::SummaryMismatch,
        MarkKind::HiddenEffect,
        MarkKind::DataAsCode,
        MarkKind::Unclear,
        MarkKind::CanonMismatch,
        MarkKind::Unreadable,
    ] {
        assert_eq!(serde_json::to_value(k).unwrap(), k.code());
    }
}

#[test]
fn unknown_fields_and_values_are_refused() {
    let base = format!(
        r#"{{"v":1,"op":"result","args":{{"marks":[{{"kind":"unclear","line":0,"step":1}}],"outcome":"reviewed","plan_hash":"{H}","plan_id":"pp-1"}}}}"#
    );
    assert!(audit(&base).is_ok());
    let bad = [
        // An unknown field in the arguments.
        base.replace(r#""outcome""#, r#""extra":1,"outcome""#),
        // In a mark.
        base.replace(r#""kind":"unclear""#, r#""kind":"unclear","note":"x""#),
        // A kind, an outcome or a reason not in the list.
        base.replace(r#""kind":"unclear""#, r#""kind":"fine""#),
        base.replace(r#""outcome":"reviewed""#, r#""outcome":"ok""#),
        base.replace(
            r#""outcome":"reviewed""#,
            r#""outcome":"not_reviewed","reason":"tired""#,
        ),
        // A negative line, a line that is not a number.
        base.replace(r#""line":0"#, r#""line":-1"#),
        base.replace(r#""line":0"#, r#""line":"1""#),
        // The old form: marks as step numbers.
        base.replace(r#"[{"kind":"unclear","line":0,"step":1}]"#, "[1]"),
        // An outcome is required.
        base.replace(r#""outcome":"reviewed","#, ""),
        // Unknown fields in pending and fetch.
        r#"{"v":1,"op":"pending","args":{"all":true}}"#.to_string(),
        r#"{"v":1,"op":"fetch","args":{"plan_id":"pp-1","scripts":false}}"#.to_string(),
        r#"{"v":1,"op":"fetch","args":{}}"#.to_string(),
    ];
    for b in bad {
        assert_ne!(b, base);
        assert_eq!(audit(&b), Err(Error::BadRequest), "{b}");
    }
    // The hashes must be well formed.
    for b in [
        base.replace(r#""outcome""#, r#""request_sha256":"sha256:x","outcome""#),
        base.replace(r#""outcome""#, r#""answer_sha256":"md5:00","outcome""#),
        base.replace(r#""pp-1""#, r#""PP 1""#),
        r#"{"v":1,"op":"fetch","args":{"plan_id":"../x"}}"#.to_string(),
    ] {
        assert_eq!(audit(&b), Err(Error::BadField), "{b}");
    }
}

#[test]
fn at_most_the_limit_of_marks_and_none_twice() {
    let marks = |n: u32| (0..n).map(|i| mark(i, 0, MarkKind::Unclear)).collect();
    let req = |marks| AuditRequest::Result {
        plan_id: "pp-1".into(),
        plan_hash: H.into(),
        outcome: AuditOutcome::Reviewed,
        reason: None,
        marks,
        request_sha256: None,
        answer_sha256: None,
    };
    let max = MAX_AUDIT_MARKS as u32;
    let line = encode_request(&req(marks(max))).unwrap();
    assert!(parse_request::<AuditRequest>(&line).is_ok());
    let line = encode_request(&req(marks(max + 1))).unwrap();
    assert_eq!(parse_request::<AuditRequest>(&line), Err(Error::BadField));
    // The same step and line with two kinds are two marks; the same mark
    // twice is refused.
    let two = vec![
        mark(1, 2, MarkKind::Unclear),
        mark(1, 2, MarkKind::HiddenEffect),
    ];
    let line = encode_request(&req(two)).unwrap();
    assert!(parse_request::<AuditRequest>(&line).is_ok());
    let same = vec![mark(1, 2, MarkKind::Unclear), mark(1, 2, MarkKind::Unclear)];
    let line = encode_request(&req(same)).unwrap();
    assert_eq!(parse_request::<AuditRequest>(&line), Err(Error::BadField));
}

#[test]
fn into_result_keeps_every_field() {
    let r = AuditRequest::Result {
        plan_id: "pp-1".into(),
        plan_hash: H.into(),
        outcome: AuditOutcome::NotReviewed,
        reason: Some(NotReviewedReason::AiFailed),
        marks: vec![mark(0, 0, MarkKind::Unreadable)],
        request_sha256: Some(H.into()),
        answer_sha256: Some(H2.into()),
    };
    let (id, hash, res) = r.into_result().unwrap();
    assert_eq!((id.as_str(), hash.as_str()), ("pp-1", H));
    assert_eq!(
        res,
        AuditResult {
            outcome: AuditOutcome::NotReviewed,
            reason: Some(NotReviewedReason::AiFailed),
            marks: vec![mark(0, 0, MarkKind::Unreadable)],
            request_sha256: Some(H.into()),
            answer_sha256: Some(H2.into()),
        }
    );
    assert!(AuditRequest::Pending {}.into_result().is_none());
}

#[test]
fn answers_round_trip_and_are_read_strictly() {
    let pending = vec![PendingPlan {
        plan_id: "pp-1".into(),
        plan_hash: H.into(),
    }];
    let out = encode_ok(&pending).unwrap();
    let r = parse_response::<Vec<PendingPlan>>(&out).unwrap();
    assert_eq!(r.result.unwrap(), pending);

    let fetched = Fetched {
        plan: "{}".into(),
        plan_hash: H.into(),
        scripts: vec![ScriptBundle {
            step: 2,
            canon: "true\n".into(),
            data: vec![DataSection {
                name: "d1".into(),
                content: "x".into(),
            }],
            human: "true\n".into(),
        }],
    };
    let out = encode_ok(&fetched).unwrap();
    let r = parse_response::<Fetched>(&out).unwrap();
    assert_eq!(r.result.unwrap(), fetched);
    // Without scripts the field is left out and reads back empty.
    let bare = Fetched {
        scripts: vec![],
        ..fetched
    };
    let out = encode_ok(&bare).unwrap();
    assert!(!String::from_utf8_lossy(&out).contains("scripts"));
    assert_eq!(
        parse_response::<Fetched>(&out).unwrap().result.unwrap(),
        bare
    );

    let extra =
        format!(r#"{{"v":1,"ok":true,"result":[{{"plan_id":"pp-1","plan_hash":"{H}","x":1}}]}}"#);
    assert!(parse_response::<Vec<PendingPlan>>(format!("{extra}\n").as_bytes()).is_err());
    let extra =
        format!(r#"{{"v":1,"ok":true,"result":{{"plan":"{{}}","plan_hash":"{H}","more":[]}}}}"#);
    assert!(parse_response::<Fetched>(format!("{extra}\n").as_bytes()).is_err());
    let stored = AuditResult {
        outcome: AuditOutcome::Reviewed,
        reason: None,
        marks: vec![],
        request_sha256: None,
        answer_sha256: None,
    };
    let mut v = serde_json::to_value(&stored).unwrap();
    v["extra"] = serde_json::json!(1);
    assert!(serde_json::from_value::<AuditResult>(v).is_err());
}

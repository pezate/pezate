// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The record of the last request: the key, the decision and the file.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use super::*;

const NOW: i64 = 1_795_489_200; // 2026-11-24T03:00:00Z
const KEY: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const OTHER_KEY: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
const PLAN: &str = "pp-20261124-030000-abcd0123";

struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!("pezated-plan-lastreq-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    TmpDir(d)
}

fn uid() -> u32 {
    fs::metadata("/proc/self").unwrap().uid()
}

fn waiting(called_at: i64, skips: u32) -> Previous {
    Previous::PlanWaiting {
        key: KEY.to_string(),
        called_at,
        plan_id: PLAN.to_string(),
        skips,
    }
}

fn inputs(request: &[u8]) -> KeyInputs<'_> {
    KeyInputs {
        backend: "chat_completions",
        model: "test-model",
        endpoint: "https://ai.example.invalid/v1",
        config_sha256: KEY,
        request,
        apt_newest: KEY,
    }
}

#[test]
fn skips_only_the_same_key_after_a_plan_within_a_day() {
    assert_eq!(
        decide(&waiting(NOW - 3600, 0), KEY, NOW),
        Decision::Skip {
            plan_id: PLAN.to_string(),
            called_at: NOW - 3600,
            skips: 1
        }
    );
    // The count goes on from the record.
    assert_eq!(
        decide(&waiting(NOW - 3600, 4), KEY, NOW),
        Decision::Skip {
            plan_id: PLAN.to_string(),
            called_at: NOW - 3600,
            skips: 5
        }
    );
    // Just under 23 hours: still skipped. 23 hours or more: asked.
    assert!(matches!(
        decide(&waiting(NOW - RECALL_SECS + 1, 0), KEY, NOW),
        Decision::Skip { .. }
    ));
    assert_eq!(
        decide(&waiting(NOW - RECALL_SECS, 0), KEY, NOW),
        Decision::Call(CALL_RECALL_DUE)
    );
    assert_eq!(
        decide(&waiting(NOW - 3 * RECALL_SECS, 7), KEY, NOW),
        Decision::Call(CALL_RECALL_DUE)
    );
    // The clock went back: asked.
    assert_eq!(
        decide(&waiting(NOW + 1, 0), KEY, NOW),
        Decision::Call(CALL_CLOCK_BACK)
    );
    // Another key: asked.
    assert_eq!(
        decide(&waiting(NOW - 3600, 0), OTHER_KEY, NOW),
        Decision::Call(CALL_REQUEST_CHANGED)
    );
    // After anything but a plan, or without a usable record: asked.
    assert_eq!(
        decide(&Previous::Other, KEY, NOW),
        Decision::Call(CALL_PREVIOUS_NOT_PLAN)
    );
    for code in [AI_LAST_REQUEST_MISSING, AI_LAST_REQUEST_BAD] {
        assert_eq!(
            decide(&Previous::Unusable(code), KEY, NOW),
            Decision::Call(code)
        );
    }
    // The count never wraps.
    assert!(matches!(
        decide(&waiting(NOW, u32::MAX), KEY, NOW),
        Decision::Skip {
            skips: u32::MAX,
            ..
        }
    ));
}

/// Each input of the key changes it, a byte of the request included, and
/// moving bytes from one field to the next does too (length prefixes).
#[test]
fn every_key_input_changes_the_key() {
    let req = br#"{"model":"test-model","user":"facts"}"#.to_vec();
    let base = unchanged_key(&inputs(&req));
    assert!(pezate_plan_model::is_sha256(&base), "{base}");
    assert_eq!(base, unchanged_key(&inputs(&req)));
    let mut changed = req.clone();
    changed[req.len() - 3] ^= 1;
    let variants = [
        KeyInputs {
            request: &changed,
            ..inputs(&req)
        },
        KeyInputs {
            backend: "recorded",
            ..inputs(&req)
        },
        KeyInputs {
            model: "test-model2",
            ..inputs(&req)
        },
        KeyInputs {
            endpoint: "https://ai.example.invalid/v2",
            ..inputs(&req)
        },
        KeyInputs {
            config_sha256: OTHER_KEY,
            ..inputs(&req)
        },
        KeyInputs {
            apt_newest: OTHER_KEY,
            ..inputs(&req)
        },
        // The same bytes split differently between two fields.
        KeyInputs {
            model: "test-",
            endpoint: "modelhttps://ai.example.invalid/v1",
            ..inputs(&req)
        },
    ];
    let mut seen = vec![base];
    for v in variants {
        let k = unchanged_key(&v);
        assert!(!seen.contains(&k), "{v:?}");
        seen.push(k);
    }
}

/// The format versions are fields of the key: the key is the one the
/// documented encoding gives with them, so a new version gives another.
#[test]
fn the_key_is_the_documented_encoding() {
    let req = b"{}";
    let k = inputs(req);
    let encode = |schema: &str, canon: &str| {
        let mut bytes = Vec::new();
        for f in [
            KEY_DOMAIN,
            k.backend,
            k.model,
            k.endpoint,
            schema,
            canon,
            env!("CARGO_PKG_VERSION"),
            k.config_sha256,
            "{}",
            k.apt_newest,
        ] {
            bytes.extend_from_slice(&(f.len() as u64).to_be_bytes());
            bytes.extend_from_slice(f.as_bytes());
        }
        pezate_plan_model::hash_bytes(&bytes)
    };
    assert_eq!(
        unchanged_key(&k),
        encode(
            pezate_plan_model::SCHEMA,
            pezate_plan_model::LEVEL_B_CANON_VERSION
        )
    );
    assert_ne!(
        unchanged_key(&k),
        encode("procedure/v2", pezate_plan_model::LEVEL_B_CANON_VERSION)
    );
    assert_ne!(
        unchanged_key(&k),
        encode(pezate_plan_model::SCHEMA, "level-b-canon/2")
    );
}

#[test]
fn a_written_record_reads_back() {
    let d = tmp("roundtrip");
    let f = LastRequest::new(d.0.join("ai-last-request.json"), uid());
    assert_eq!(f.read(), Previous::Unusable(AI_LAST_REQUEST_MISSING));
    f.record_plan(KEY, NOW, PLAN, 0).unwrap();
    assert_eq!(f.read(), waiting(NOW, 0));
    let meta = fs::metadata(f.path()).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, LAST_REQUEST_MODE);
    // Only hashes, the time and the plan id.
    let v: serde_json::Value = serde_json::from_slice(&fs::read(f.path()).unwrap()).unwrap();
    assert_eq!(
        v,
        serde_json::json!({"schema": LAST_REQUEST_SCHEMA, "outcome": "plan_waiting",
            "key": KEY, "at": "2026-11-24T03:00:00Z", "plan_id": PLAN, "skips": 0})
    );
    f.record_plan(KEY, NOW, PLAN, 3).unwrap();
    assert_eq!(f.read(), waiting(NOW, 3));
    f.mark_other(NOW, Some(PLAN)).unwrap();
    assert_eq!(f.read(), Previous::Other);
    f.mark_other(NOW, None).unwrap();
    assert_eq!(f.read(), Previous::Other);
    // A bad plan id is left out, never written.
    f.mark_other(NOW, Some("../x")).unwrap();
    assert_eq!(f.read(), Previous::Other);
    assert!(f.record_plan("abc", NOW, PLAN, 0).is_err());
    assert!(f.record_plan(KEY, NOW, "../x", 0).is_err());
}

#[test]
fn a_record_that_cannot_be_used_is_bad() {
    let d = tmp("bad");
    let p = d.0.join("ai-last-request.json");
    let f = LastRequest::new(&p, uid());
    let ok = |outcome: &str, key: serde_json::Value, plan: serde_json::Value, skips: i64| {
        serde_json::json!({"schema": LAST_REQUEST_SCHEMA, "outcome": outcome, "key": key,
            "at": "2026-11-24T03:00:00Z", "plan_id": plan, "skips": skips})
        .to_string()
    };
    let bad: Vec<String> = vec![
        "not json".into(),
        "".into(),
        "{}".into(),
        ok("plan_waiting", KEY.into(), PLAN.into(), 0)
            .replace(LAST_REQUEST_SCHEMA, "pezate-ai-last-request/2"),
        ok("plan_waiting", KEY.into(), PLAN.into(), 0).replace('}', ",\"x\":1}"),
        ok("plan_waiting", KEY.into(), PLAN.into(), 0)
            .replace("{", &format!("{{\"schema\":\"{LAST_REQUEST_SCHEMA}\",")),
        ok("waiting", KEY.into(), PLAN.into(), 0),
        ok("plan_waiting", serde_json::Value::Null, PLAN.into(), 0),
        ok("plan_waiting", KEY.into(), serde_json::Value::Null, 0),
        ok("plan_waiting", "sha256:abc".into(), PLAN.into(), 0),
        ok("plan_waiting", KEY.to_uppercase().into(), PLAN.into(), 0),
        ok("plan_waiting", KEY.into(), "../plan".into(), 0),
        ok("plan_waiting", KEY.into(), PLAN.into(), -1),
        ok("plan_waiting", KEY.into(), PLAN.into(), 1 << 40),
        ok("other", KEY.into(), serde_json::Value::Null, 0),
        ok("other", serde_json::Value::Null, serde_json::Value::Null, 2),
        ok("plan_waiting", KEY.into(), PLAN.into(), 0).replace("2026-11-24T03:00:00Z", "yesterday"),
    ];
    for text in &bad {
        fs::write(&p, text).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(f.read(), Previous::Unusable(AI_LAST_REQUEST_BAD), "{text}");
    }
    // A good one, then the same file made unsafe.
    fs::write(&p, ok("plan_waiting", KEY.into(), PLAN.into(), 0)).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(f.read(), waiting(NOW, 0));
    for mode in [0o620, 0o602, 0o666] {
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            f.read(),
            Previous::Unusable(AI_LAST_REQUEST_BAD),
            "{mode:o}"
        );
    }
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(f.read(), waiting(NOW, 0));
    // Another owner.
    assert_eq!(
        LastRequest::new(&p, uid().wrapping_add(1)).read(),
        Previous::Unusable(AI_LAST_REQUEST_BAD)
    );
    // A link, even to a good file.
    let link = d.0.join("link.json");
    std::os::unix::fs::symlink(&p, &link).unwrap();
    assert_eq!(
        LastRequest::new(&link, uid()).read(),
        Previous::Unusable(AI_LAST_REQUEST_BAD)
    );
    // Not a regular file.
    let dir = d.0.join("dir.json");
    fs::create_dir(&dir).unwrap();
    assert_eq!(
        LastRequest::new(&dir, uid()).read(),
        Previous::Unusable(AI_LAST_REQUEST_BAD)
    );
    // Too big, even when padded with spaces only.
    let big = format!(
        "{}{}",
        ok("plan_waiting", KEY.into(), PLAN.into(), 0),
        " ".repeat(MAX_LAST_REQUEST_FILE as usize)
    );
    fs::write(&p, big).unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(f.read(), Previous::Unusable(AI_LAST_REQUEST_BAD));
}

/// A record that cannot be written is removed, so an older plan cannot
/// stay behind it; the failure is still returned.
#[test]
fn a_failed_mark_removes_the_record() {
    let d = tmp("markfail");
    let p = d.0.join("ai-last-request.json");
    let f = LastRequest::new(&p, uid());
    f.record_plan(KEY, NOW, PLAN, 0).unwrap();
    // The temporary file's name is a directory: the write fails.
    fs::create_dir(d.0.join(".ai-last-request.json.tmp")).unwrap();
    assert_eq!(
        f.mark_other_or_remove(NOW, Some(PLAN)),
        Err(AI_LAST_REQUEST_WRITE_FAILED)
    );
    assert_eq!(f.read(), Previous::Unusable(AI_LAST_REQUEST_MISSING));
    // No file (here, not even its directory): left as it is, nothing is
    // created, and that is no failure (no file already asks).
    let g = LastRequest::new(d.0.join("none").join("ai-last-request.json"), uid());
    assert_eq!(g.mark_other_or_remove(NOW, None), Ok(()));
    assert!(!d.0.join("none").exists());
    fs::remove_dir(d.0.join(".ai-last-request.json.tmp")).unwrap();
    assert_eq!(f.mark_other_or_remove(NOW, None), Ok(()));
    assert!(!f.path().exists());
}

const ALL_STATES: [pezate_ipc::State; 13] = {
    use pezate_ipc::State as S;
    [
        S::Pending,
        S::AwaitingSecond,
        S::Approved,
        S::Running,
        S::Verifying,
        S::Done,
        S::Rejected,
        S::Expired,
        S::Invalid,
        S::RollingBack,
        S::RolledBack,
        S::AwaitingReboot,
        S::NeedsAttention,
    ]
};

/// The words are the executor's own names of its states.
#[test]
fn state_words_are_the_executor_names() {
    for s in ALL_STATES {
        assert_eq!(serde_json::to_value(s).unwrap(), state_word(s));
    }
}

/// Only `pending` keeps a skip; every other state, and every failure to
/// learn it, asks.
#[test]
fn only_a_pending_plan_keeps_the_skip() {
    let skip = Decision::Skip {
        plan_id: PLAN.to_string(),
        called_at: NOW,
        skips: 1,
    };
    assert_eq!(
        confirm_waiting(skip.clone(), Ok(pezate_ipc::State::Pending)),
        (skip.clone(), "pending")
    );
    for s in ALL_STATES {
        if s == pezate_ipc::State::Pending {
            continue;
        }
        assert_eq!(
            confirm_waiting(skip.clone(), Ok(s)),
            (Decision::Call(CALL_PLAN_NOT_WAITING), state_word(s))
        );
    }
    for code in [
        PLAN_STATE_UNKNOWN_PLAN,
        PLAN_STATE_CONNECT_FAILED,
        "bad_response",
    ] {
        assert_eq!(
            confirm_waiting(skip.clone(), Err(code)),
            (Decision::Call(CALL_PLAN_STATE_UNKNOWN), code)
        );
    }
}

/// The `status` request on the plan socket and the reading of its answer.
#[test]
fn the_executor_is_asked_for_the_plan_state() {
    use std::io::{BufRead, Write};
    let ask = |answer: Vec<u8>| {
        let (mut a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            let mut b = b;
            let mut line = Vec::new();
            std::io::BufReader::new(&mut b)
                .read_until(b'\n', &mut line)
                .unwrap();
            let req: pezate_ipc::PlanRequest = pezate_ipc::parse_request(&line).unwrap();
            assert_eq!(
                req,
                pezate_ipc::PlanRequest::Status {
                    plan_id: PLAN.to_string()
                }
            );
            let _ = b.write_all(&answer);
        });
        let r = query_state(&mut a, PLAN);
        t.join().unwrap();
        r
    };
    for s in ALL_STATES {
        assert_eq!(ask(pezate_ipc::encode_ok(s).unwrap()), Ok(s));
    }
    assert_eq!(
        ask(pezate_ipc::encode_err("unknown_plan", "no such procedure").unwrap()),
        Err(PLAN_STATE_UNKNOWN_PLAN)
    );
    assert_eq!(
        ask(pezate_ipc::encode_err("internal", "internal").unwrap()),
        Err("executor_refused")
    );
    assert_eq!(
        ask(b"{\"v\":1,\"ok\":true,\"result\":\"maybe\"}\n".to_vec()),
        Err("bad_response")
    );
    assert_eq!(ask(Vec::new()), Err("no_response"));
    // No executor listening.
    let d = tmp("nosock");
    assert_eq!(
        query_socket(&d.0.join("plan.sock"), PLAN),
        Err(PLAN_STATE_CONNECT_FAILED)
    );
}

/// The recall comes at least one hour before the notifier's
/// `ai_no_success_24h` window ends, so the hourly timer's jitter cannot
/// raise it while an unchanged plan waits; and the model is still asked
/// at least once a day.
#[test]
fn the_recall_is_an_hour_inside_the_no_success_window() {
    use pezate_plan_model::plan_status::AI_NO_SUCCESS_SECS;
    assert_eq!(RECALL_SECS, 23 * 3600);
    const { assert!(RECALL_SECS + 3600 <= AI_NO_SUCCESS_SECS) };
    const { assert!(RECALL_SECS <= 24 * 3600) };
}

#[test]
fn fixed_names() {
    assert_eq!(LAST_REQUEST_FILE, "/var/lib/pezate/ai-last-request.json");
    assert_eq!(LAST_REQUEST_SCHEMA, "pezate-ai-last-request/1");
    for s in [
        LAST_REQUEST_BAD_WARNING,
        LAST_REQUEST_WRITE_FAILED_WARNING,
        UNCHANGED_LINE,
        KEY_DOMAIN,
        AI_LAST_REQUEST_MISSING,
        AI_LAST_REQUEST_BAD,
        AI_LAST_REQUEST_WRITE_FAILED,
        CALL_PREVIOUS_NOT_PLAN,
        CALL_REQUEST_CHANGED,
        CALL_RECALL_DUE,
        CALL_CLOCK_BACK,
        CALL_PLAN_NOT_WAITING,
        CALL_PLAN_STATE_UNKNOWN,
        CALL_KEY_UNAVAILABLE,
        PLAN_STATE_UNKNOWN_PLAN,
        PLAN_STATE_CONNECT_FAILED,
        AI_LAST_REQUEST_OVERRIDE_REFUSED,
    ] {
        assert!(s.is_ascii(), "{s}");
    }
    assert!(LAST_REQUEST_BAD_WARNING.contains(AI_LAST_REQUEST_BAD));
    assert!(LAST_REQUEST_WRITE_FAILED_WARNING.contains(AI_LAST_REQUEST_WRITE_FAILED));
    assert!(UNCHANGED_LINE.contains(crate::event_kind::PLANNING_UNCHANGED));
    assert!(pezate_plan_model::is_plan_id(NEUTRAL_PLAN_ID));
    assert_eq!(crate::run::parse_time(NEUTRAL_TIME), Some(0));
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `check` on `admin.sock` over a real socket: it works while paused, logs
//! who asked, is limited, is refused on a machine whose timer is disabled,
//! and is refused to a peer the socket does not allow.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use pezate_ipc::{AdminRequest, CheckStarted, Empty};
use serde_json::Value;

use crate::server::{Kind, Policy, SocketSpec};
use crate::tests::{call, env, status, PATIENCE};

const FETCH: &str = "pezate-fetch.service";
const SCAN: &str = "pezate-scan.service";

fn uid() -> u32 {
    crate::env::my_uid().unwrap()
}

fn events(e: &crate::tests::Env, kind: &str) -> Vec<Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == kind)
        .map(|l| l["data"].clone())
        .collect()
}

#[test]
fn check_starts_both_units_while_paused_and_logs_who_asked() {
    let e = env("check");
    let d = e.start();
    let _: Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    assert!(status(&d).paused);
    let got: CheckStarted = call(&d, Kind::Admin, &AdminRequest::Check {}).unwrap();
    assert_eq!(got, CheckStarted::new(vec![FETCH.into(), SCAN.into()]));
    assert_eq!(e.seen.lock().unwrap().fixed_started, [FETCH, SCAN]);
    // Still paused; nothing else ran.
    assert!(status(&d).paused);
    assert!(e.seen.lock().unwrap().log.is_empty());
    let u = uid();
    assert_eq!(
        events(&e, crate::event_kind::CHECK_REQUESTED),
        [serde_json::json!({"op": "check", "uid": u})]
    );
    assert_eq!(
        events(&e, crate::event_kind::CHECK_STARTED),
        [serde_json::json!({"op": "check", "uid": u, "units": [FETCH, SCAN]})]
    );
    // A second one at once is limited, and logged once.
    for _ in 0..3 {
        let r = call::<_, CheckStarted>(&d, Kind::Admin, &AdminRequest::Check {}).unwrap_err();
        assert_eq!(r.code, pezate_ipc::check::CHECK_RATE_LIMITED);
        assert_eq!(r.detail, pezate_ipc::check::CHECK_RATE_LIMITED_DETAIL);
    }
    assert_eq!(e.seen.lock().unwrap().fixed_started, [FETCH, SCAN]);
    let refused: Vec<Value> = events(&e, crate::event_kind::REQUEST_REFUSED)
        .into_iter()
        .filter(|v| v["op"] == "check")
        .collect();
    assert_eq!(
        refused,
        [serde_json::json!({"op": "check", "uid": u, "code": "check_rate_limited"})]
    );
    d.stop().unwrap();
}

#[test]
fn check_is_refused_while_a_timer_is_disabled() {
    let e = env("check-timer");
    e.seen.lock().unwrap().timer_state = Some("disabled");
    let d = e.start();
    let r = call::<_, CheckStarted>(&d, Kind::Admin, &AdminRequest::Check {}).unwrap_err();
    assert_eq!(r.code, pezate_ipc::check::CHECK_TIMER_DISABLED);
    assert_eq!(
        r.detail,
        "pezate-fetch.timer is disabled on this machine; enable the timer, or to run it by \
         hand: sudo systemctl start pezate-fetch.service"
    );
    assert!(e.seen.lock().unwrap().fixed_started.is_empty());
    assert!(events(&e, crate::event_kind::CHECK_REQUESTED).is_empty());
    // Enabled again: it goes through (the refusal did not count).
    e.seen.lock().unwrap().timer_state = None;
    let _: CheckStarted = call(&d, Kind::Admin, &AdminRequest::Check {}).unwrap();
    assert_eq!(e.seen.lock().unwrap().fixed_started, [FETCH, SCAN]);
    d.stop().unwrap();
}

#[test]
fn check_is_refused_to_a_peer_the_socket_does_not_allow() {
    let mut e = env("check-peer");
    let u = uid();
    // Denied wins over listed and over `any`.
    e.opts.admin = SocketSpec {
        policy: Policy {
            uids: vec![u],
            any: true,
            deny_uids: vec![u],
        },
        ..e.opts.admin.clone()
    };
    let d = e.start();
    let line = pezate_ipc::encode_request(&AdminRequest::Check {}).unwrap();
    let mut s = UnixStream::connect(d.socket(Kind::Admin)).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    let _ = s.write_all(&line);
    let mut out = Vec::new();
    match s.read_to_end(&mut out) {
        Ok(_) => {
            let r: pezate_ipc::Response<Value> = pezate_ipc::parse_response(&out).unwrap();
            assert_eq!(r.error.unwrap().code, "peer_not_allowed");
        }
        Err(err) => assert_eq!(err.kind(), std::io::ErrorKind::ConnectionReset),
    }
    d.stop().unwrap();
    assert!(e.seen.lock().unwrap().fixed_started.is_empty());
    assert!(events(&e, crate::event_kind::CHECK_REQUESTED).is_empty());
}

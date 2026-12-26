// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The queue from the connection threads to the core: bounded, a full
//! queue answers `busy` at once, and a request whose sender withdrew it
//! (its wait ran out, or its connection ended) is emptied right away and
//! skipped by the core.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::mpsc;

use super::{core_busy, core_stopping, enqueue, take, Job, Req, CORE_QUEUE};

fn code(line: &[u8]) -> String {
    let v: serde_json::Value = serde_json::from_slice(line).unwrap();
    v["error"]["code"].as_str().unwrap().to_string()
}

#[test]
fn the_queue_holds_one_job_per_connection_served_at_once() {
    assert_eq!(CORE_QUEUE, 16);
}

#[test]
fn a_full_queue_answers_busy_and_takes_a_request_again_once_drained() {
    let (jobs, rx) = mpsc::sync_channel::<Job>(CORE_QUEUE);
    let mut held = Vec::new();
    for _ in 0..CORE_QUEUE {
        held.push(enqueue(&jobs, Req::StartNotice, 1000).unwrap());
    }
    let Err(out) = enqueue(&jobs, Req::StartNotice, 1000) else {
        panic!("a full queue took one more job");
    };
    assert_eq!(out, core_busy());
    assert_eq!(code(&out), "busy");
    // The core takes one: there is room for one more request.
    let job = rx.try_recv().unwrap();
    assert!(take(&job).is_some());
    let p = enqueue(&jobs, Req::StartNotice, 1000).unwrap();
    assert!(matches!(
        enqueue(&jobs, Req::StartNotice, 1000),
        Err(ref o) if *o == core_busy()
    ));
    // Drained: every request queued is taken, in order, the last one too.
    let mut taken = 0;
    while let Ok(job) = rx.try_recv() {
        assert!(take(&job).is_some());
        taken += 1;
    }
    assert_eq!(taken, CORE_QUEUE);
    drop(held);
    drop(p);
    assert!(enqueue(&jobs, Req::StartNotice, 1000).is_ok());
}

#[test]
fn a_withdrawn_request_is_emptied_at_once_and_skipped_by_the_core() {
    let (jobs, rx) = mpsc::sync_channel::<Job>(CORE_QUEUE);
    // Its connection ended before the core came to it.
    let gone = enqueue(&jobs, Req::StartNotice, 1000).unwrap();
    drop(gone);
    // Its wait ran out.
    let waited = enqueue(&jobs, Req::StartNotice, 1000).unwrap();
    assert!(waited.withdraw());
    // Still waiting, then taken by the core: too late to withdraw.
    let served = enqueue(&jobs, Req::Stop, 1000).unwrap();

    let first = rx.try_recv().unwrap();
    assert!(first.req.lock().unwrap().is_none(), "freed before the core");
    assert!(take(&first).is_none(), "the core skips it");
    let second = rx.try_recv().unwrap();
    assert!(take(&second).is_none(), "the core skips it");
    let third = rx.try_recv().unwrap();
    assert!(matches!(take(&third), Some(Req::Stop)));
    assert!(!served.withdraw());
}

#[test]
fn a_queue_without_its_core_answers_stopping() {
    let (jobs, rx) = mpsc::sync_channel::<Job>(CORE_QUEUE);
    drop(rx);
    let Err(out) = enqueue(&jobs, Req::StartNotice, 1000) else {
        panic!("a queue without its core took a job");
    };
    assert_eq!(out, core_stopping());
}

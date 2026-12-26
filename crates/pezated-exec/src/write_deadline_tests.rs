// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! A peer that sends a request and never reads the answer: the write of
//! the answer is bounded by its deadline ([`super::write_all_by`], the
//! request deadline from the start of the write), so the connection's
//! thread ends and gives its place back; nothing is kept for the peer
//! but the answer already built, which is dropped with the thread. Only
//! what the code guarantees is tested: the deadline of the write and the
//! place given back. Every wait has a deadline.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use super::{write_all_by, Kind};
use crate::tests::{env, status, PATIENCE};

/// More than any socket buffer takes: the peer never reads, so the
/// write blocks once the buffers are full.
const LARGE: usize = 8 * 1024 * 1024;

#[test]
fn a_write_to_a_peer_that_never_reads_stops_at_its_deadline() {
    let out = vec![b'x'; LARGE];
    // The whole write's deadline ends it, though each write alone could
    // wait longer.
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let within = Duration::from_millis(500);
    let t = Instant::now();
    assert!(!write_all_by(
        &mut ours,
        &out,
        within,
        Duration::from_secs(30)
    ));
    let took = t.elapsed();
    assert!(
        took >= within - Duration::from_millis(50),
        "stopped early: {took:?}"
    );
    assert!(took < Duration::from_secs(10), "{took:?}");
    drop(theirs);
    // A single write that waits its own timeout ends it too, long before
    // the deadline.
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let t = Instant::now();
    assert!(!write_all_by(
        &mut ours,
        &out,
        Duration::from_secs(30),
        Duration::from_millis(100)
    ));
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
    // The peer is still there, and never read.
    drop(theirs);
}

#[test]
fn a_write_the_peer_takes_in_time_is_whole() {
    let (mut ours, theirs) = UnixStream::pair().unwrap();
    let out = b"{\"v\":1}\n".to_vec();
    assert!(write_all_by(
        &mut ours,
        &out,
        Duration::from_secs(5),
        Duration::from_secs(1)
    ));
    drop(ours);
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut &theirs, &mut got).unwrap();
    assert_eq!(got, out);
}

/// Wait, with a deadline, until `k` holds `n` connections.
fn wait_held(d: &super::Daemon, k: Kind, n: usize) {
    let t = Instant::now();
    while d.held(k) != n {
        assert!(
            t.elapsed() < PATIENCE,
            "timed out: {k:?} holds {}",
            d.held(k)
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Wait, with a deadline, until the daemon has closed its end of `s`,
/// without reading anything: a byte written after the request line (the
/// daemon reads up to the newline only) fails once the other end is
/// closed.
fn closed_by_the_daemon(s: &mut UnixStream) {
    let t = Instant::now();
    loop {
        if s.write(b" ").is_err() {
            return;
        }
        assert!(t.elapsed() < PATIENCE, "timed out: the daemon closed");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Live: more peers than the socket's places each send `status` and keep
/// their connection open without reading. Each connection's thread ends
/// and gives its place back, so the next peers are served, not refused
/// with `executor_busy`, and `status` still answers.
#[test]
fn peers_that_never_read_do_not_keep_their_places() {
    let mut e = env("conn-noread");
    e.opts.request_deadline = Duration::from_secs(1);
    let d = e.start();
    let line = pezate_ipc::encode_request(&pezate_ipc::AdminRequest::Status {}).unwrap();
    let places = crate::conn::limit(Kind::Admin).pool;
    let mut kept = Vec::new();
    for _ in 0..places * 2 {
        let mut s = UnixStream::connect(d.socket(Kind::Admin)).unwrap();
        s.set_write_timeout(Some(PATIENCE)).unwrap();
        s.write_all(&line).unwrap();
        // Never read; the connection stays open on this side.
        closed_by_the_daemon(&mut s);
        kept.push(s);
        wait_held(&d, Kind::Admin, 0);
    }
    let _ = status(&d);
    drop(kept);
    d.stop().unwrap();
}

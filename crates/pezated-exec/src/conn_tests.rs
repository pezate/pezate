// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The connection limits: the pools and caps with fake uids, the journal
//! lines and their thinning, and, on a live daemon over real sockets,
//! the deadline of a slow writer, the separate pools, the uid's cap, the
//! fixed `executor_busy` line, and a place given back before the end of
//! the stream. Every wait has a deadline.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::server::{Daemon, Kind};
use crate::tests::{env, status, PATIENCE};

const ROOT: u32 = 0;

fn my_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

// ------------------------------------------------------------ the numbers

#[test]
fn the_numbers() {
    assert_eq!(REQUEST_DEADLINE, Duration::from_secs(5));
    assert_eq!(limit(Kind::Plan), PLAN);
    assert_eq!(limit(Kind::Admin), ADMIN);
    assert_eq!(limit(Kind::Audit), AUDIT);
    assert_eq!((PLAN.pool, PLAN.per_uid, PLAN.root_reserve), (4, 4, 0));
    assert_eq!((ADMIN.pool, ADMIN.per_uid, ADMIN.root_reserve), (8, 3, 1));
    assert_eq!((AUDIT.pool, AUDIT.per_uid, AUDIT.root_reserve), (4, 4, 0));
    // Together the 16 threads of the one shared limit before.
    assert_eq!(PLAN.pool + ADMIN.pool + AUDIT.pool, 16);
    assert_eq!(ADMIN.cap(ROOT), 8);
    assert_eq!(ADMIN.cap(1000), 3);
    assert_eq!(ADMIN.shared(), 7);
    assert_eq!(PLAN.shared(), 4);
}

// -------------------------------------------------------------- the pools

#[test]
fn each_socket_has_its_own_pool() {
    let p = Arc::new(Pools::default());
    let planner = 990;
    let mut held = Vec::new();
    for _ in 0..PLAN.pool {
        held.push(p.acquire(Kind::Plan, planner).unwrap());
    }
    assert_eq!(p.acquire(Kind::Plan, planner).unwrap_err(), Full::Uid);
    // A full plan.sock takes nothing from admin.sock or audit.sock.
    assert_eq!(p.held(Kind::Plan), 4);
    assert_eq!(p.held(Kind::Admin), 0);
    let a = p.acquire(Kind::Admin, 1000).unwrap();
    let b = p.acquire(Kind::Audit, 992).unwrap();
    // Nor does the same uid's use of another socket count against it.
    let c = p.acquire(Kind::Admin, planner).unwrap();
    assert_eq!(p.held(Kind::Admin), 2);
    drop((a, b, c));
    assert_eq!(p.held(Kind::Admin), 0);
    assert_eq!(p.held(Kind::Audit), 0);
    held.pop();
    assert!(p.acquire(Kind::Plan, planner).is_ok());
}

#[test]
fn a_uid_has_a_cap_on_each_socket() {
    let p = Arc::new(Pools::default());
    let mut mine = Vec::new();
    for _ in 0..ADMIN.per_uid {
        mine.push(p.acquire(Kind::Admin, 1000).unwrap());
    }
    assert_eq!(p.acquire(Kind::Admin, 1000).unwrap_err(), Full::Uid);
    // Another member still gets in.
    let other = p.acquire(Kind::Admin, 1001).unwrap();
    // A place given back can be taken again.
    mine.pop();
    let again = p.acquire(Kind::Admin, 1000).unwrap();
    assert_eq!(p.held(Kind::Admin), 4);
    drop((mine, other, again));
    assert_eq!(p.held(Kind::Admin), 0);
}

#[test]
fn members_cannot_take_roots_place() {
    let p = Arc::new(Pools::default());
    let mut held = Vec::new();
    // Three members fill the places not kept for root: 3 + 3 + 1.
    for (uid, n) in [(1000, 3), (1001, 3), (1002, 1)] {
        for _ in 0..n {
            held.push(p.acquire(Kind::Admin, uid).unwrap());
        }
    }
    assert_eq!(p.held(Kind::Admin), ADMIN.shared());
    for uid in [1002, 1003, 990] {
        assert_eq!(p.acquire(Kind::Admin, uid).unwrap_err(), Full::Socket);
    }
    // Root still gets the place kept for it, then the pool is full.
    let root = p.acquire(Kind::Admin, ROOT).unwrap();
    assert_eq!(p.acquire(Kind::Admin, ROOT).unwrap_err(), Full::Socket);
    // A member's place given back goes to anyone; root's comes back to
    // root only.
    drop(root);
    assert_eq!(p.acquire(Kind::Admin, 1003).unwrap_err(), Full::Socket);
    let root = p.acquire(Kind::Admin, ROOT).unwrap();
    drop(root);
    held.pop();
    let m = p.acquire(Kind::Admin, 1003).unwrap();
    assert_eq!(p.acquire(Kind::Admin, 1004).unwrap_err(), Full::Socket);
    assert!(p.acquire(Kind::Admin, ROOT).is_ok());
    drop(m);
}

#[test]
fn root_may_use_the_whole_pool_and_no_more() {
    let p = Arc::new(Pools::default());
    let held: Vec<_> = (0..ADMIN.pool)
        .map(|_| p.acquire(Kind::Admin, ROOT).unwrap())
        .collect();
    assert_eq!(p.acquire(Kind::Admin, ROOT).unwrap_err(), Full::Uid);
    assert_eq!(p.acquire(Kind::Admin, 1000).unwrap_err(), Full::Socket);
    drop(held);
    assert_eq!(p.held(Kind::Admin), 0);
}

// --------------------------------------------------------- journal lines

#[test]
fn the_journal_lines() {
    assert_eq!(
        line(Kind::Admin, 1000, 1000, Event::Busy(Full::Socket), 0),
        "pezated-exec connection_refused socket=admin.sock uid=1000 code=executor_busy limit=socket"
    );
    assert_eq!(
        line(Kind::Plan, 990, 990, Event::Busy(Full::Uid), 4),
        "pezated-exec connection_refused socket=plan.sock uid=990 code=executor_busy limit=uid suppressed=4"
    );
    assert_eq!(
        line(Kind::Audit, 992, 992, Event::Timeout, 0),
        "pezated-exec connection_closed socket=audit.sock uid=992 code=request_timeout"
    );
    assert_eq!(
        line(Kind::Plan, 1000, 100, Event::NotAllowed, 2),
        "pezated-exec peer_not_allowed socket=plan.sock uid=1000 gid=100 suppressed=2"
    );
}

#[test]
fn the_journal_is_thinned_per_socket_uid_and_line() {
    let j = Journal::default();
    let t0 = Instant::now();
    let busy = Event::Busy(Full::Socket);
    let lines: Vec<String> = (0..10)
        .filter_map(|_| j.note(Kind::Admin, 1000, 1000, busy, t0))
        .collect();
    assert_eq!(
        lines,
        vec![line(Kind::Admin, 1000, 1000, busy, 0)],
        "one line for a burst"
    );
    // Another uid, socket or line has its own counter.
    assert!(j.note(Kind::Admin, 1001, 1001, busy, t0).is_some());
    assert!(j.note(Kind::Plan, 1000, 1000, busy, t0).is_some());
    assert!(j
        .note(Kind::Admin, 1000, 1000, Event::Busy(Full::Uid), t0)
        .is_some());
    assert!(j
        .note(Kind::Admin, 1000, 1000, Event::Timeout, t0)
        .is_some());
    let almost = t0 + NOTE_WINDOW - Duration::from_millis(1);
    assert_eq!(j.note(Kind::Admin, 1000, 1000, busy, almost), None);
    assert_eq!(
        j.note(Kind::Admin, 1000, 1000, busy, t0 + NOTE_WINDOW)
            .unwrap(),
        "pezated-exec connection_refused socket=admin.sock uid=1000 code=executor_busy limit=socket suppressed=10"
    );
    assert_eq!(NOTE_WINDOW, crate::refusal_note::WINDOW);
}

/// Many uids fill the counters: the lines of the uids without a counter
/// share one window, so a full table writes at most `MAX_NOTED + 1`
/// lines in a window; the next one tells how many were left out.
#[test]
fn a_full_journal_table_has_a_global_bound() {
    let j = Journal::default();
    let t0 = Instant::now();
    let busy = Event::Busy(Full::Uid);
    let max = u32::try_from(MAX_NOTED).unwrap();
    let n = (0..max * 10)
        .filter(|uid| j.note(Kind::Plan, 10_000 + uid, 1, busy, t0).is_some())
        .count();
    assert_eq!(n, MAX_NOTED + 1);
    // The window over: the next uid without a counter carries the count
    // of those left out (all but the counters and the one line).
    let later = t0 + NOTE_WINDOW;
    let l = j.note(Kind::Plan, 99_999, 1, busy, later).unwrap();
    let left_out = max * 10 - max - 1;
    assert_eq!(
        l,
        format!(
            "pezated-exec connection_refused socket=plan.sock uid=99999 code=executor_busy limit=uid suppressed_untracked={left_out}"
        )
    );
}

// ------------------------------------------------------------- live tests

/// Wait, with a deadline, until `k` holds `n` connections.
fn wait_held(d: &Daemon, k: Kind, n: usize) {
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

/// Connect and send nothing: a connection that holds its place.
fn idle(d: &Daemon, k: Kind) -> UnixStream {
    let s = UnixStream::connect(d.socket(k)).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    s
}

/// Connect and read what the daemon sends, with a deadline.
fn refused_line(d: &Daemon, k: Kind) -> Vec<u8> {
    let mut s = UnixStream::connect(d.socket(k)).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    buf
}

fn busy_bytes() -> Vec<u8> {
    br#"{"v":1,"ok":false,"error":{"code":"executor_busy","detail":"too many connections; try again later"}}"#
        .iter()
        .copied()
        .chain(*b"\n")
        .collect()
}

#[test]
fn a_full_socket_gets_the_busy_line_and_admin_still_answers() {
    let e = env("conn-pool");
    let d = e.start();
    let cap = limit(Kind::Plan).cap(my_uid());
    let held: Vec<_> = (0..cap).map(|_| idle(&d, Kind::Plan)).collect();
    wait_held(&d, Kind::Plan, cap);
    // The next one on plan.sock: the fixed line, then the end.
    assert_eq!(refused_line(&d, Kind::Plan), busy_bytes());
    assert_eq!(d.held(Kind::Plan), cap);
    // admin.sock is its own pool: status answers.
    let _ = status(&d);
    let r: pezate_ipc::Response<serde_json::Value> =
        pezate_ipc::parse_response(&busy_bytes()).unwrap();
    let err = r.error.unwrap();
    assert_eq!(err.code, pezate_ipc::EXECUTOR_BUSY);
    assert_eq!(err.detail, pezate_ipc::EXECUTOR_BUSY_DETAIL);
    drop(held);
    wait_held(&d, Kind::Plan, 0);
    d.stop().unwrap();
}

#[test]
fn one_uid_cannot_fill_admin() {
    let e = env("conn-uid");
    let d = e.start();
    let cap = limit(Kind::Admin).cap(my_uid());
    let mut held: Vec<_> = (0..cap).map(|_| idle(&d, Kind::Admin)).collect();
    wait_held(&d, Kind::Admin, cap);
    assert_eq!(refused_line(&d, Kind::Admin), busy_bytes());
    // A place given back: status answers again.
    held.pop();
    wait_held(&d, Kind::Admin, cap - 1);
    let _ = status(&d);
    drop(held);
    wait_held(&d, Kind::Admin, 0);
    d.stop().unwrap();
}

/// Sets the flag when dropped, also on a panic, so that the threads of a
/// scope stop and the scope can end.
struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }
}

/// Threads that keep the CPUs busy until `stop` is set: the load under
/// which a place given back late would show.
fn load<'s>(s: &'s std::thread::Scope<'s, '_>, stop: &'s std::sync::atomic::AtomicBool) {
    let n = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
        .clamp(2, 4);
    for _ in 0..n {
        s.spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                std::hint::spin_loop();
            }
        });
    }
}

/// One request on a new connection, the answer read to its end. A
/// refused connection may fail the write (the daemon closes with the
/// request unread) or end the read in a reset after the line, so neither
/// error is fatal here: the bytes read are what counts.
fn exchange(path: &std::path::Path, line: &[u8]) -> Vec<u8> {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    let _ = s.write_all(line);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    buf
}

/// A client sending one request at a time, each on a new connection
/// opened once the answer before has been read to its end, is never
/// refused by its own finished connection: the daemon gives the place
/// back before the peer can see the end of the stream. With all places
/// but one held by idle connections of the same uid, a place given back
/// late would refuse the next request; under load, many times over.
#[test]
fn a_sequential_client_is_never_refused_by_its_own_last_connection() {
    use std::sync::atomic::AtomicBool;
    const ROUNDS: usize = 400;
    let mut e = env("conn-seq");
    // The idle connections must outlast the loop, however slow.
    e.opts.request_deadline = Duration::from_secs(600);
    e.opts.io_timeout = Duration::from_secs(600);
    let d = e.start();
    let cap = limit(Kind::Admin).cap(my_uid());
    let held: Vec<_> = (0..cap - 1).map(|_| idle(&d, Kind::Admin)).collect();
    wait_held(&d, Kind::Admin, cap - 1);
    let path = d.socket(Kind::Admin);
    let status = pezate_ipc::encode_request(&pezate_ipc::AdminRequest::Status {}).unwrap();
    // A malformed request now and then: answered with its code, the same
    // way out.
    let bad = b"{\"v\":1,\"op\":\"pause\",\"args\":{},\"x\":1}\n".to_vec();
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        let _stop = StopOnDrop(&stop);
        load(s, &stop);
        for i in 0..ROUNDS {
            let line = if i % 10 == 9 { &bad } else { &status };
            let out = exchange(&path, line);
            assert_ne!(out, busy_bytes(), "refused in round {i}");
            let r: pezate_ipc::Response<serde_json::Value> = pezate_ipc::parse_response(&out)
                .unwrap_or_else(|_| panic!("round {i}: {:?}", String::from_utf8_lossy(&out)));
            if i % 10 == 9 {
                assert_eq!(r.error.unwrap().code, "bad_request", "round {i}");
            } else {
                assert!(r.result.is_some(), "round {i}: {:?}", r.error);
            }
            // The end of the stream came after the place was given back.
            assert_eq!(d.held(Kind::Admin), cap - 1, "round {i}");
        }
    });
    drop(held);
    wait_held(&d, Kind::Admin, 0);
    d.stop().unwrap();
}

/// Clients of one uid sending at once still get no more places than the
/// uid's cap: with two places free, four clients in a loop are served
/// and refused, the socket never holds more than the cap, and with every
/// place held a request is refused each time.
#[test]
fn concurrent_clients_of_one_uid_stay_within_the_cap() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    const CLIENTS: usize = 4;
    const ROUNDS: usize = 100;
    let mut e = env("conn-concurrent");
    // The idle connections must outlast the loop, however slow.
    e.opts.request_deadline = Duration::from_secs(600);
    e.opts.io_timeout = Duration::from_secs(600);
    let d = e.start();
    let cap = limit(Kind::Admin).cap(my_uid());
    let mut held: Vec<_> = (0..cap - 2).map(|_| idle(&d, Kind::Admin)).collect();
    wait_held(&d, Kind::Admin, cap - 2);
    let path = d.socket(Kind::Admin);
    let line = pezate_ipc::encode_request(&pezate_ipc::AdminRequest::Status {}).unwrap();
    let stop = AtomicBool::new(false);
    let most = AtomicUsize::new(0);
    let (served, refused) = (AtomicUsize::new(0), AtomicUsize::new(0));
    std::thread::scope(|s| {
        let _stop = StopOnDrop(&stop);
        s.spawn(|| {
            while !stop.load(Ordering::SeqCst) {
                most.fetch_max(d.held(Kind::Admin), Ordering::SeqCst);
                std::thread::yield_now();
            }
        });
        let clients: Vec<_> = (0..CLIENTS)
            .map(|_| {
                s.spawn(|| {
                    for _ in 0..ROUNDS {
                        let out = exchange(&path, &line);
                        if out == busy_bytes() {
                            refused.fetch_add(1, Ordering::SeqCst);
                        } else {
                            let r: pezate_ipc::Response<serde_json::Value> =
                                pezate_ipc::parse_response(&out).unwrap();
                            assert!(r.result.is_some(), "{:?}", r.error);
                            served.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                })
            })
            .collect();
        for c in clients {
            c.join().unwrap();
        }
    });
    assert!(most.load(Ordering::SeqCst) <= cap, "{most:?}");
    assert_eq!(
        served.load(Ordering::SeqCst) + refused.load(Ordering::SeqCst),
        CLIENTS * ROUNDS
    );
    assert!(served.load(Ordering::SeqCst) > 0);
    wait_held(&d, Kind::Admin, cap - 2);
    // Every place held: each request is refused, and nothing more is held.
    held.extend((0..2).map(|_| idle(&d, Kind::Admin)));
    wait_held(&d, Kind::Admin, cap);
    for i in 0..20 {
        assert_eq!(exchange(&path, &line), busy_bytes(), "round {i}");
        assert_eq!(d.held(Kind::Admin), cap, "round {i}");
    }
    drop(held);
    wait_held(&d, Kind::Admin, 0);
    d.stop().unwrap();
}

#[test]
fn a_slow_writer_is_closed_at_the_deadline() {
    let mut e = env("conn-slow");
    let deadline = Duration::from_secs(1);
    e.opts.request_deadline = deadline;
    let d = e.start();
    let mut s = UnixStream::connect(d.socket(Kind::Admin)).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    s.set_write_timeout(Some(PATIENCE)).unwrap();
    let mut w = s.try_clone().unwrap();
    // One byte every 100 ms, far apart from the per-read timeout, until
    // the daemon closes or 20 s pass.
    let writer = std::thread::spawn(move || {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(20) {
            if w.write_all(b" ").is_err() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        false
    });
    let t = Instant::now();
    let mut buf = Vec::new();
    // The daemon closes without an answer (or the close resets the
    // connection, as the unread bytes may do).
    let _ = s.read_to_end(&mut buf);
    let took = t.elapsed();
    assert!(buf.is_empty(), "{:?}", String::from_utf8_lossy(&buf));
    assert!(took >= deadline - Duration::from_millis(200), "{took:?}");
    assert!(took < Duration::from_secs(15), "{took:?}");
    assert!(writer.join().unwrap(), "the daemon closed the connection");
    wait_held(&d, Kind::Admin, 0);
    // Nothing is held: a request in time is answered.
    let _ = status(&d);
    d.stop().unwrap();
}

#[test]
fn a_request_in_time_is_answered_when_spread_out() {
    let mut e = env("conn-spread");
    e.opts.request_deadline = Duration::from_secs(10);
    let d = e.start();
    let line = pezate_ipc::encode_request(&pezate_ipc::AdminRequest::Status {}).unwrap();
    let mut s = UnixStream::connect(d.socket(Kind::Admin)).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    let (a, b) = line.split_at(line.len() / 2);
    s.write_all(a).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    s.write_all(b).unwrap();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    let r: pezate_ipc::Response<serde_json::Value> = pezate_ipc::parse_response(&buf).unwrap();
    assert!(r.result.is_some());
    d.stop().unwrap();
}

// ------------------------------------------ the record `show` hands out

#[test]
fn show_logs_the_approval_record_it_hands_out() {
    use pezate_exec::Shown;
    let e = env("conn-issued");
    let d = e.start();
    crate::tests::submit(&d, "pp-1", "openssl");
    let shown: Shown = crate::tests::call(
        &d,
        Kind::Admin,
        &pezate_ipc::AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    d.stop().unwrap();
    let rec = pezate_approval::record::parse_stage1(shown.record.as_bytes()).unwrap();
    let issued: Vec<serde_json::Value> = e
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == crate::event_kind::APPROVAL_ISSUED)
        .collect();
    assert_eq!(issued.len(), 1, "{issued:?}");
    let data = &issued[0]["data"];
    assert_eq!(data["op"], "show");
    assert_eq!(data["approval_id"], rec.approval_id.as_str());
    assert_eq!(data["stage"], 1);
    assert_eq!(data["plan_hash"], shown.plan_hash.as_str());
    assert_eq!(data["not_after"], rec.not_after.as_str());
    // Never the record itself.
    assert!(data.get("record").is_none());
}

// ------------------------------------- a large submission in the deadline

/// A `submit` line of the largest size `plan.sock` takes (its envelope
/// padded with JSON whitespace, which the strict parse allows) is read
/// whole and accepted with the production deadline: the deadline bounds
/// a slow peer, not a large request sent at once.
#[test]
fn a_submission_of_the_largest_size_is_accepted_in_the_deadline() {
    let mut e = env("conn-large");
    e.opts.request_deadline = REQUEST_DEADLINE;
    let d = e.start();
    let host_id = status(&d).host_id;
    let bytes = crate::tests::procedure(&host_id, "pp-1", "openssl");
    let mut line = pezate_ipc::encode_request(&pezate_ipc::PlanRequest::Submit {
        plan: String::from_utf8(bytes).unwrap(),
        planner_audit_head: crate::tests::HEAD.into(),
        scripts: vec![],
        config_sha256: None,
        planner_audit_genesis: None,
    })
    .unwrap();
    let max = pezate_ipc::MAX_PLAN_MESSAGE;
    // `...}\n` becomes `...<spaces>}\n`, exactly `max` bytes.
    let tail = line.split_off(line.len() - 2);
    line.resize(max - tail.len(), b' ');
    line.extend_from_slice(&tail);
    assert_eq!(line.len(), max);
    let _: pezate_ipc::PlanRequest = pezate_ipc::parse_request(&line).unwrap();

    let mut s = UnixStream::connect(d.socket(Kind::Plan)).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    s.set_write_timeout(Some(PATIENCE)).unwrap();
    let t = Instant::now();
    s.write_all(&line).unwrap();
    let sent = t.elapsed();
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    assert!(sent < REQUEST_DEADLINE, "{sent:?}");
    let r: pezate_ipc::Response<pezate_ipc::Empty> = pezate_ipc::parse_response(&buf)
        .unwrap_or_else(|_| {
            panic!("no answer: {:?}", String::from_utf8_lossy(&buf));
        });
    assert!(r.error.is_none(), "{:?}", r.error);
    assert!(r.result.is_some());
    assert_eq!(
        crate::tests::state_of(&d, "pp-1"),
        Some(pezate_ipc::State::Pending)
    );
    d.stop().unwrap();
}

// ------------------------------- refusals about different plans apart

/// `request_refused` is thinned per uid, op, code and plan hash: the
/// same refusal about two plans gives two lines, each with its plan's
/// hash (the executor's own); again about the same plan within the
/// window it is only counted. A plan id the executor does not hold
/// names no hash, and those refusals share one counter.
#[test]
fn refusals_about_different_plans_are_not_folded() {
    use pezate_exec::Shown;
    let e = env("conn-thin-plan");
    let d = e.start();
    crate::tests::submit(&d, "pp-1", "openssl");
    crate::tests::submit(&d, "pp-2", "zlib1g");
    let mut hashes = Vec::new();
    for id in ["pp-1", "pp-2", "pp-1", "pp-2"] {
        let shown: Shown = crate::tests::call(
            &d,
            Kind::Admin,
            &pezate_ipc::AdminRequest::Show { plan_id: id.into() },
        )
        .unwrap();
        if !hashes.contains(&shown.plan_hash) {
            hashes.push(shown.plan_hash.clone());
        }
        let err = crate::tests::call::<_, pezate_ipc::Empty>(
            &d,
            Kind::Admin,
            &pezate_ipc::AdminRequest::Approve {
                plan_id: id.into(),
                plan_hash: shown.plan_hash,
                txn_hash: shown.txn_hash,
                signature: "not a signature".into(),
            },
        )
        .unwrap_err();
        assert_ne!(err.code, "");
    }
    for _ in 0..2 {
        let err = crate::tests::call::<_, pezate_ipc::Empty>(
            &d,
            Kind::Admin,
            &pezate_ipc::AdminRequest::Reject {
                plan_id: "pp-9".into(),
                reason: "none".into(),
            },
        )
        .unwrap_err();
        assert_ne!(err.code, "");
    }
    d.stop().unwrap();
    let refused: Vec<serde_json::Value> = e
        .log_lines()
        .into_iter()
        .filter(|l| l["event"] == crate::event_kind::REQUEST_REFUSED)
        .map(|l| l["data"].clone())
        .collect();
    let approve: Vec<&serde_json::Value> =
        refused.iter().filter(|v| v["op"] == "approve").collect();
    assert_eq!(approve.len(), 2, "{refused:?}");
    assert_eq!(approve[0]["code"], approve[1]["code"]);
    let named: Vec<&str> = approve
        .iter()
        .map(|v| v["plan_hash"].as_str().unwrap())
        .collect();
    assert_eq!(named, hashes);
    assert!(approve.iter().all(|v| v.get("suppressed").is_none()));
    let reject: Vec<&serde_json::Value> = refused.iter().filter(|v| v["op"] == "reject").collect();
    assert_eq!(reject.len(), 1, "{refused:?}");
    assert!(reject[0].get("plan_hash").is_none());
}

#[test]
fn the_plan_key_is_the_hash_bytes_of_a_well_formed_hash_only() {
    use crate::dhost::plan_key;
    let h = format!("sha256:{}", "0f".repeat(32));
    assert_eq!(plan_key(&h), Some([0x0f; 32]));
    let mixed = format!("sha256:00{}ff", "a1".repeat(30));
    let k = plan_key(&mixed).unwrap();
    assert_eq!((k[0], k[1], k[31]), (0x00, 0xa1, 0xff));
    for bad in [
        String::new(),
        "0f".repeat(32),
        format!("sha256:{}", "0F".repeat(32)),
        format!("sha256:{}", "0f".repeat(31)),
        format!("sha512:{}", "0f".repeat(32)),
    ] {
        assert_eq!(plan_key(&bad), None, "{bad}");
    }
}

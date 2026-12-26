// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use pezate_healthcheck::{HttpCheck, COMMAND_PATH, EXIT_FAIL, EXIT_PASS, EXIT_SETUP};

use crate::http::{self, parse_status_line};
use crate::launch::{run, Setup};

fn me() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self").unwrap().uid()
}

/// A temporary directory, removed with its contents on drop, also when
/// the test panics.
struct TmpDir(std::path::PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl std::ops::Deref for TmpDir {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl AsRef<std::path::Path> for TmpDir {
    fn as_ref(&self) -> &std::path::Path {
        &self.0
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!("pezate-hc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    TmpDir(d)
}

fn put(dir: &Path, name: &str, text: &str) {
    let p = dir.join(format!("{name}.toml"));
    std::fs::write(&p, text).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

fn setup(dir: &Path, net: &str) -> Setup {
    Setup {
        dir: dir.to_path_buf(),
        owner: me(),
        unit_net: Some(net.into()),
        euid: me().max(1),
        timeout: pezate_healthcheck::HTTP_TIMEOUT,
    }
}

fn first_existing(paths: &[&str]) -> String {
    paths
        .iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or_else(|| panic!("none of {paths:?}"))
        .to_string()
}

fn sh() -> String {
    first_existing(&["/bin/sh", "/usr/bin/sh"])
}

fn truth() -> String {
    first_existing(&["/bin/true", "/usr/bin/true"])
}

fn command_profile(argv: &[&str]) -> String {
    let list: Vec<String> = argv.iter().map(|a| format!("{a:?}")).collect();
    format!("command = [{}]\n", list.join(", "))
}

#[test]
fn status_lines() {
    assert_eq!(parse_status_line(b"HTTP/1.1 200 OK\r"), Ok(200));
    assert_eq!(parse_status_line(b"HTTP/1.0 302"), Ok(302));
    assert_eq!(parse_status_line(b"HTTP/1.1 503 \r"), Ok(503));
    for bad in [
        &b""[..],
        b"HTTP/2 200 OK",
        b"HTTP/1.1  200 OK",
        b"HTTP/1.1 20 OK",
        b"HTTP/1.1 2000 OK",
        b"HTTP/1.1 099 x",
        b"HTTP/1.1 600 x",
        b"http/1.1 200 OK",
        b"HTTP/1.x 200 OK",
        b"garbage",
    ] {
        assert!(parse_status_line(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn commands_run_without_shell_or_environment() {
    let d = tmp("cmd");
    let s = setup(&d, "0");
    put(&d, "ok", &command_profile(&[&truth()]));
    assert_eq!(run(&s, "ok"), EXIT_PASS);
    put(
        &d,
        "bad",
        &command_profile(&[&first_existing(&["/bin/false", "/usr/bin/false"])]),
    );
    assert_eq!(run(&s, "bad"), EXIT_FAIL);
    // Arguments are passed as they are, never through a shell.
    put(
        &d,
        "args",
        &command_profile(&[&sh(), "-c", "[ \"$0\" = 'a;b' ]", "a;b"]),
    );
    assert_eq!(run(&s, "args"), EXIT_PASS);
    // Only PATH is set (the test process itself has HOME and more).
    let env_test = format!(
        "[ -z \"${{HOME-}}\" ] && [ -z \"${{CARGO-}}\" ] && [ \"$PATH\" = '{COMMAND_PATH}' ]"
    );
    put(&d, "env", &command_profile(&[&sh(), "-c", &env_test]));
    assert_eq!(run(&s, "env"), EXIT_PASS);
    // stdin is /dev/null: a read sees the end at once.
    put(&d, "stdin", &command_profile(&[&sh(), "-c", "! read x"]));
    assert_eq!(run(&s, "stdin"), EXIT_PASS);
    put(
        &d,
        "nosuch",
        &command_profile(&["/nonexistent/pezate-test"]),
    );
    assert_eq!(run(&s, "nosuch"), EXIT_SETUP);
    // A command never runs in the network unit.
    assert_eq!(run(&setup(&d, "1"), "ok"), EXIT_SETUP);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn setup_is_checked_first() {
    let d = tmp("setup");
    put(&d, "ok", &command_profile(&[&truth()]));
    assert_eq!(run(&setup(&d, "0"), "ok"), EXIT_PASS);
    for net in [None, Some("yes"), Some(""), Some("01")] {
        let s = Setup {
            unit_net: net.map(Into::into),
            ..setup(&d, "0")
        };
        assert_eq!(run(&s, "ok"), EXIT_SETUP, "{net:?}");
    }
    let root = Setup {
        euid: 0,
        ..setup(&d, "0")
    };
    assert_eq!(run(&root, "ok"), EXIT_SETUP);
    assert_eq!(run(&setup(&d, "0"), "missing"), EXIT_SETUP);
    for bad in ["", "-x", "../ok", "Ok"] {
        assert_eq!(run(&setup(&d, "0"), bad), EXIT_SETUP, "{bad:?}");
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Answer one connection with `answer` after reading the request; returns
/// the port and a handle giving the request received.
fn serve_once(answer: &'static [u8]) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.ends_with(b"\r\n\r\n") {
            match s.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => req.extend_from_slice(&buf[..n]),
            }
        }
        let _ = s.write_all(answer);
        req
    });
    (port, t)
}

fn http_profile(port: u16, expect: u16) -> String {
    format!(
        "net = true\nhttp = {{ port = {port}, path = \"/health?x=1\", expect_status = {expect} }}\n"
    )
}

#[test]
fn http_checks() {
    let d = tmp("http");
    let s = setup(&d, "1");
    let (port, t) = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    put(&d, "web", &http_profile(port, 200));
    assert_eq!(run(&s, "web"), EXIT_PASS);
    let req = t.join().unwrap();
    assert_eq!(
        req,
        format!("GET /health?x=1 HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
            .as_bytes()
    );
    // Another status fails; a redirect is a status, never followed.
    let (port, _t) = serve_once(b"HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/\r\n\r\n");
    put(&d, "web", &http_profile(port, 200));
    assert_eq!(run(&s, "web"), EXIT_FAIL);
    let (port, _t) = serve_once(b"HTTP/1.1 302 Found\r\nLocation: http://10.0.0.1/\r\n\r\n");
    put(&d, "web", &http_profile(port, 302));
    assert_eq!(run(&s, "web"), EXIT_PASS);
    // A garbled answer, or a status line too long, fails.
    let (port, _t) = serve_once(b"garbage\r\n\r\n");
    put(&d, "web", &http_profile(port, 200));
    assert_eq!(run(&s, "web"), EXIT_FAIL);
    let long: &'static [u8] = Box::leak(vec![b'H'; 4096].into_boxed_slice());
    let (port, _t) = serve_once(long);
    put(&d, "web", &http_profile(port, 200));
    assert_eq!(run(&s, "web"), EXIT_FAIL);
    // Nothing listening: the check fails (not a setup error).
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    put(&d, "web", &http_profile(port, 200));
    assert_eq!(run(&s, "web"), EXIT_FAIL);
    // An HTTP profile in the no-network unit is a setup error.
    assert_eq!(run(&setup(&d, "0"), "web"), EXIT_SETUP);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn http_has_one_deadline() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        // Trickle one byte at a time, never ending the line.
        for _ in 0..40 {
            if s.write_all(b"H").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let h = HttpCheck {
        host: "127.0.0.1".parse().unwrap(),
        port,
        path: "/".into(),
        expect_status: 200,
        tls: None,
    };
    let start = std::time::Instant::now();
    assert_eq!(
        http::status(&h, Duration::from_millis(300)).unwrap_err(),
        "no_answer"
    );
    assert!(start.elapsed() < Duration::from_secs(2));
    let _ = t.join();
}

/// Answers reads from a script: `None` is a read a signal interrupted.
struct Interrupted {
    script: Vec<Option<&'static [u8]>>,
    timeouts: std::cell::RefCell<Vec<Duration>>,
}

impl Read for Interrupted {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let next = if self.script.len() > 1 {
            self.script.remove(0)
        } else {
            self.script.first().copied().flatten()
        };
        match next {
            None => {
                std::thread::sleep(Duration::from_millis(5));
                Err(std::io::ErrorKind::Interrupted.into())
            }
            Some(b) => {
                buf[..b.len()].copy_from_slice(b);
                Ok(b.len())
            }
        }
    }
}

fn record(s: &Interrupted, d: Duration) -> std::io::Result<()> {
    s.timeouts.borrow_mut().push(d);
    Ok(())
}

#[test]
fn http_read_retries_an_interrupted_read() {
    let mut s = Interrupted {
        script: vec![None, Some(b"HTTP/1.0 200 OK\r\n")],
        timeouts: Default::default(),
    };
    let end = std::time::Instant::now() + Duration::from_secs(5);
    let mut buf = [0u8; 64];
    let n = http::read_before(&mut s, end, &mut buf, record).unwrap();
    assert_eq!(&buf[..n], b"HTTP/1.0 200 OK\r\n");
    // The socket timeout was set again, to what was left, before the retry.
    let t = s.timeouts.borrow();
    assert_eq!(t.len(), 2);
    assert!(t[1] <= t[0] && t[0] <= Duration::from_secs(5));
}

#[test]
fn http_read_interrupted_until_the_deadline_is_no_answer() {
    let mut s = Interrupted {
        script: vec![None],
        timeouts: Default::default(),
    };
    let start = std::time::Instant::now();
    let end = start + Duration::from_millis(100);
    let mut buf = [0u8; 64];
    assert_eq!(
        http::read_before(&mut s, end, &mut buf, record).unwrap_err(),
        "no_answer"
    );
    assert!(start.elapsed() >= Duration::from_millis(100));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(s.timeouts.borrow().len() > 1);
}

/// Every read sleeps `pause` (none when zero) and is then interrupted. Each
/// timeout set is recorded with `floor`: an instant no later than when the
/// code under test computed it (the start, or the end of the last read).
struct Storm {
    pause: Duration,
    floor: std::cell::Cell<std::time::Instant>,
    set: std::cell::RefCell<Vec<(std::time::Instant, Duration)>>,
}

impl Read for Storm {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        if !self.pause.is_zero() {
            std::thread::sleep(self.pause);
        }
        self.floor.set(std::time::Instant::now());
        Err(std::io::ErrorKind::Interrupted.into())
    }
}

#[test]
fn http_interrupt_storm_never_passes_the_deadline() {
    use std::time::Instant;
    for pause in [Duration::ZERO, Duration::from_millis(3)] {
        let start = Instant::now();
        let mut s = Storm {
            pause,
            floor: std::cell::Cell::new(start),
            set: Default::default(),
        };
        let end = start + Duration::from_millis(100);
        let mut buf = [0u8; 16];
        let r = http::read_before(&mut s, end, &mut buf, |s: &Storm, d| {
            s.set.borrow_mut().push((s.floor.get(), d));
            Ok(())
        });
        let ended = Instant::now();
        assert_eq!(r.unwrap_err(), "no_answer");
        assert!(ended >= end);
        // One interrupted read may still be under way at the deadline; the
        // margin covers that and scheduling on a loaded machine.
        assert!(ended <= end + pause + Duration::from_millis(250));
        // What was left was computed after `floor`, so a timeout that
        // never reaches past the deadline is at most `end - floor`. This
        // holds exactly, however late the thread is scheduled.
        let set = s.set.borrow();
        assert!(!set.is_empty());
        assert!(set.iter().all(|(floor, d)| *floor + *d <= end));
    }
}

#[test]
fn failure_lines_carry_a_fixed_reason_and_numbers_only() {
    use pezate_healthcheck::reason::{fail_line, failure_reason, FAIL_REASONS, TLS_FAIL_REASONS};
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    use crate::launch::command_detail;

    assert_eq!(
        command_detail(ExitStatus::from_raw(3 << 8)),
        "exit status 3"
    );
    assert_eq!(command_detail(ExitStatus::from_raw(9)), "signal 9");
    let line = fail_line(
        "web",
        "command_failed",
        Some(&command_detail(ExitStatus::from_raw(1 << 8))),
    );
    assert_eq!(
        line,
        "pezate-healthcheck: web: failed: command_failed (exit status 1)"
    );
    assert_eq!(
        failure_reason(line.as_bytes(), "web"),
        Some("command_failed")
    );

    // Every code the TLS verification can give is a fixed TLS reason.
    for r in [0, 2, 9, 10, 18, 19, 20, 21, 50, 62, 64, 9999, -1] {
        for pins in [false, true] {
            let code = crate::https::verify_error(r, pins);
            assert!(TLS_FAIL_REASONS.contains(&code), "{r} {pins}: {code}");
            assert!(FAIL_REASONS.contains(&code), "{code}");
        }
    }
    // An error string that is not a code is never printed as it is.
    let raw = "error:0A000086:SSL routines::certificate verify failed";
    let line = fail_line("web", raw, None);
    assert_eq!(line, "pezate-healthcheck: web: failed: check_failed");
    assert!(!line.contains("SSL"));
}

#[test]
fn http_codes_are_fixed_reasons() {
    use pezate_healthcheck::reason::FAIL_REASONS;
    // A closed port, and a status line that is not one.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let h = HttpCheck {
        port,
        path: "/".into(),
        expect_status: 200,
        host: "127.0.0.1".parse().unwrap(),
        tls: None,
    };
    let e = http::status(&h, Duration::from_secs(2)).unwrap_err();
    assert!(FAIL_REASONS.contains(&e), "{e}");
    for bad in [&b"nonsense"[..], b"HTTP/1.1 99 x", b""] {
        if let Err(e) = parse_status_line(bad) {
            assert!(FAIL_REASONS.contains(&e), "{e}");
        }
    }
}

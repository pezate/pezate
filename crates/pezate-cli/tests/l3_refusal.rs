// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezate show` and `pezate approve` of a procedure with a script step
//! (Level-B). The executor refuses such a procedure at `submit` and stores
//! nothing, so it answers `show` for its plan id with `unknown_plan` and
//! the fixed detail (pinned at the daemon in `pezated-exec`). Here a
//! socket answers exactly that, and the command prints the refusal on
//! standard error and exits 1: an error, not a hand-off (3) and not a
//! full executor (4). `approve` asks `show` first and stops there;
//! `approve --dangerous` needs a terminal before it connects.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Longest wait for anything here.
const PATIENCE: Duration = Duration::from_secs(60);

/// A fresh directory for one test's socket.
fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pezate-cli-l3-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Serve every connection on `l` with `answer` until `n` requests were
/// read or the patience runs out; give the request lines read.
fn serve(l: UnixListener, answer: Vec<u8>, n: usize) -> std::thread::JoinHandle<Vec<String>> {
    l.set_nonblocking(true).unwrap();
    std::thread::spawn(move || {
        let start = Instant::now();
        let mut seen = Vec::new();
        while seen.len() < n && start.elapsed() < PATIENCE {
            match l.accept() {
                Ok((mut s, _)) => {
                    s.set_nonblocking(false).unwrap();
                    s.set_read_timeout(Some(PATIENCE)).unwrap();
                    s.set_write_timeout(Some(PATIENCE)).unwrap();
                    let mut buf = Vec::new();
                    let _ = s.read_to_end(&mut buf);
                    seen.push(String::from_utf8_lossy(&buf).into_owned());
                    let _ = s.write_all(&answer);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
        seen
    })
}

/// Run `pezate` with `args`, standard input empty; give its exit code
/// and standard error. Killed past the patience.
fn run(args: &[&str]) -> (Option<i32>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pezate"))
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > PATIENCE {
            let _ = child.kill();
            let _ = child.wait();
            panic!("pezate {args:?} did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut err = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut err)
        .unwrap();
    (status.code(), err)
}

#[test]
fn show_and_approve_of_a_refused_script_procedure_exit_1_with_unknown_plan() {
    let d = dir("unknown");
    let sock = d.join("admin.sock");
    let s = sock.to_str().unwrap();
    let answer = pezate_ipc::encode_err("unknown_plan", pezate_ipc::REFUSED_DETAIL).unwrap();
    let cmds: [&[&str]; 3] = [
        &["show", "pp-1", "--socket", s],
        &["show", "pp-1", "--json", "--socket", s],
        &["approve", "pp-1", "--key", "k", "--socket", s],
    ];
    let server = serve(UnixListener::bind(&sock).unwrap(), answer, cmds.len());
    let mut got = Vec::new();
    for cmd in cmds {
        got.push((cmd, run(cmd)));
    }
    // The second stage asks for a terminal before it connects: without
    // one it fails the same way (1) and sends nothing.
    let dangerous = run(&[
        "approve",
        "--dangerous",
        "pp-1",
        "--key",
        "k",
        "--socket",
        s,
    ]);
    let seen = server.join().unwrap();
    let _ = std::fs::remove_dir_all(&d);

    for (cmd, (code, err)) in got {
        assert_eq!(code, Some(1), "{cmd:?}: {err}");
        assert_eq!(
            err, "pezate: executor refused: unknown_plan (refused by the executor)\n",
            "{cmd:?}"
        );
    }
    assert_eq!(
        dangerous,
        (
            Some(1),
            "pezate: the second stage needs a terminal\n".to_string()
        )
    );
    // One request each, and each the show of the plan: approve sends
    // nothing else after the refusal.
    assert_eq!(seen.len(), 3, "{seen:?}");
    for line in &seen {
        let v: serde_json::Value = serde_json::from_str(line.trim_end()).unwrap();
        assert_eq!(v["op"], "show", "{line}");
        assert_eq!(v["args"]["plan_id"], "pp-1", "{line}");
    }
}

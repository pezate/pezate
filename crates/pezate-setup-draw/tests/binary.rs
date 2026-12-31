// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The installed program, run the way pezate-setup-root runs it: fd 0
//! and fd 1 one end of a socket pair, fd 2 `/dev/null`, the environment
//! `PATH` and `TERM` only, no argument.
//!
//! The program refuses to run as root and with any supplementary group
//! (the launcher's helper starts it with none). So the tests that need
//! it to get past that check are ignored where they cannot pass: they
//! need a user that is not root and has no supplementary group, which is
//! how the scenario tests in a VM start it. What is run everywhere: the
//! refusals that come first. Every step after them is also tested in
//! the library's tests, on the same code, with no process started.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_pezate-setup-draw");

fn frame(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = tag.to_vec();
    v.extend((payload.len() as u32).to_be_bytes());
    v.extend(payload);
    v
}

/// The reason on the tests that only pass as a lowered user.
macro_rules! lowered_only {
    () => {
        "needs a user that is not root and has no supplementary group, as pezate-setup-lower starts the role: run in a VM"
    };
}

/// For the ignored tests when they are run: the program also refuses
/// when the test run itself was started with a descriptor above 2 that
/// every child inherits (then the launcher would refuse to start at
/// all, `fds_inherited`).
fn can_run() -> bool {
    let inherited = pezate_setup_root::real::inherited_fds(Path::new("/proc")).unwrap();
    assert!(
        inherited.is_empty(),
        "the test run was started with descriptors {inherited:?} open"
    );
    assert!(lowered(), "run as root or with supplementary groups");
    true
}

/// Whether the test's user passes the program's check of its ids.
fn lowered() -> bool {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = |key: &str| -> Vec<u32> {
        status
            .lines()
            .find_map(|l| l.strip_prefix(key))
            .unwrap()
            .split_ascii_whitespace()
            .map(|n| n.parse().unwrap())
            .collect()
    };
    line("Uid:").iter().all(|u| *u != 0)
        && line("Gid:").iter().all(|g| *g != 0)
        && line("Groups:").is_empty()
}

fn command(program: &str, theirs: UnixStream) -> Command {
    let fd_in: OwnedFd = theirs.try_clone().unwrap().into();
    let fd_out: OwnedFd = theirs.into();
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("TERM", "xterm-256color")
        .stdin(Stdio::from(fd_in))
        .stdout(Stdio::from(fd_out))
        .stderr(Stdio::null());
    cmd
}

/// Start `program` on a new socket pair. The command, and with it the
/// test's copies of the program's end, is dropped here: the launcher's
/// end then sees the end of the stream when the program exits.
fn start_program(program: &str, change: impl FnOnce(&mut Command)) -> (Child, UnixStream) {
    let (ours, theirs) = UnixStream::pair().unwrap();
    let mut cmd = command(program, theirs);
    change(&mut cmd);
    let child = cmd.spawn().unwrap();
    drop(cmd);
    ours.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    (child, ours)
}

fn start(change: impl FnOnce(&mut Command)) -> (Child, UnixStream) {
    start_program(BIN, change)
}

fn finish(mut child: Child, mut ours: UnixStream) -> (i32, Vec<u8>) {
    let mut out = Vec::new();
    let _ = ours.read_to_end(&mut out);
    (child.wait().unwrap().code().unwrap_or(-1), out)
}

fn dmps() -> Vec<u8> {
    frame(b"DMPS", b"pezate-setup-draw/1")
}

#[test]
#[ignore = lowered_only!()]
fn it_says_dumpable_and_proc_agrees() {
    if !can_run() {
        return;
    }
    let (mut child, mut ours) = start(|_| {});
    let mut got = vec![0; dmps().len()];
    ours.read_exact(&mut got).unwrap();
    assert_eq!(got, dmps());
    // proc(5): the files of a process that is not dumpable are owned by
    // root. The frame was sent after the attribute was cleared, so no
    // waiting: this is the check the launcher makes when it reads DMPS.
    let status = format!("/proc/{}/status", child.id());
    assert_eq!(std::fs::metadata(&status).unwrap().uid(), 0);
    // And the launcher's own reading of /proc says the same, with the
    // test's uid in the place of pezate-setup.
    let me = std::fs::metadata("/proc/self/status").unwrap().uid();
    assert!(pezate_setup_root::procs::not_dumpable(
        Path::new("/proc"),
        child.id(),
        me,
        0
    ));
    // (Which program it runs, /proc/<pid>/exe, only root can read for a
    // process that is not dumpable: the launcher's check of it is
    // tested in a VM.)
    // The launcher goes away: the program ends, having sent nothing more.
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    let mut rest = Vec::new();
    let _ = ours.read_to_end(&mut rest);
    assert!(rest.is_empty());
    assert_eq!(child.wait().unwrap().code(), Some(2));
}

#[test]
#[ignore = lowered_only!()]
fn a_hello_without_a_terminal_is_answered_with_the_reason() {
    if !can_run() {
        return;
    }
    let (child, ours) = start(|_| {});
    let sock: OwnedFd = ours.try_clone().unwrap().into();
    let null: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    pezate_setup_root::real::send_draw_hello(&sock, "en", &null).unwrap();
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    let (code, out) = finish(child, ours);
    let mut want = dmps();
    want.extend(frame(b"STOP", b"not_a_terminal"));
    assert_eq!((code, out), (1, want));
}

#[test]
#[ignore = lowered_only!()]
fn the_front_s_hello_gets_no_answer() {
    if !can_run() {
        return;
    }
    // The terminal and an AI socket, as the front is sent them.
    let (child, ours) = start(|_| {});
    let sock: OwnedFd = ours.try_clone().unwrap().into();
    let null: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    let (ai, _other) = UnixStream::pair().unwrap();
    let ai: OwnedFd = ai.into();
    pezate_setup_root::real::send_hello(&sock, "en", &null, &ai).unwrap();
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(finish(child, ours), (2, dmps()));
}

#[test]
fn an_argument_or_another_variable_is_refused_before_anything_is_sent() {
    let (child, ours) = start(|c| {
        c.arg("--help");
    });
    assert_eq!(finish(child, ours), (2, vec![]));
    let (child, ours) = start(|c| {
        c.env("LD_DEBUG", "all");
    });
    assert_eq!(finish(child, ours), (2, vec![]));
}

#[test]
#[ignore = lowered_only!()]
fn an_inherited_descriptor_is_refused_before_anything_is_sent() {
    if !can_run() {
        return;
    }
    // The shell opens fd 3 and executes the program with it: what a
    // starter that leaked a descriptor (an AI socket, say) would do.
    // (Through env -i: the shell exports variables of its own.)
    let (child, ours) = start_program("/bin/sh", |c| {
        c.arg("-c")
            .arg(r#"exec env -i PATH=/usr/bin:/bin TERM=xterm "$0" 3</dev/null"#)
            .arg(BIN);
    });
    assert_eq!(finish(child, ours), (2, vec![]));
    // The same shell without the extra descriptor: the program starts
    // (so the refusal above was the descriptor's).
    let (child, ours) = start_program("/bin/sh", |c| {
        c.arg("-c")
            .arg(r#"exec env -i PATH=/usr/bin:/bin TERM=xterm "$0""#)
            .arg(BIN);
    });
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(finish(child, ours), (2, dmps()));
}

#[test]
fn fd_0_and_fd_1_must_be_the_same_socket() {
    // Two sockets.
    let (_other_ours, other) = UnixStream::pair().unwrap();
    let (child, ours) = start(|c| {
        c.stdin(Stdio::from(OwnedFd::from(other)));
    });
    assert_eq!(finish(child, ours), (2, vec![]));
    // No socket.
    let mut child = Command::new(BIN)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut out = Vec::new();
    child.stdout.take().unwrap().read_to_end(&mut out).unwrap();
    assert_eq!(child.wait().unwrap().code(), Some(2));
    assert!(out.is_empty());
}

#[test]
#[ignore = lowered_only!()]
fn it_writes_nothing_but_frames_and_ends_when_the_launcher_does() {
    if !can_run() {
        return;
    }
    // Garbage in the place of HELO: no answer, and it ends at once.
    let (child, mut ours) = start(|_| {});
    ours.write_all(b"\x1b[2J\x1b[Hroot: write these now? [y/N] ")
        .unwrap();
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    let t = Instant::now();
    assert_eq!(finish(child, ours), (2, dmps()));
    assert!(t.elapsed() < Duration::from_secs(20));
}

#[test]
fn a_user_with_supplementary_groups_or_root_gets_nothing() {
    if lowered() {
        // Covered by the tests above, which then run with --ignored.
        return;
    }
    // Started on a socket as the launcher does it, but not lowered: the
    // check of the ids comes before the first frame.
    let (child, ours) = start(|_| {});
    ours.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(finish(child, ours), (2, vec![]));
}

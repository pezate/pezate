// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use pezate_setup_root as root;
use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags};

use super::*;

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pezate-setup-draw-{}-{}-{name}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

fn pair() -> (OwnedFd, OwnedFd) {
    let (a, b) = UnixStream::pair().unwrap();
    (a.into(), b.into())
}

fn null() -> OwnedFd {
    std::fs::File::open("/dev/null").unwrap().into()
}

fn frame(tag: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut v = tag.to_vec();
    v.extend((payload.len() as u32).to_be_bytes());
    v.extend(payload);
    v
}

/// Send `bytes` with `n` descriptors (each `/dev/null`) in one sendmsg.
fn send_with_fds(sock: &OwnedFd, bytes: &[u8], n: usize) {
    let files: Vec<OwnedFd> = (0..n).map(|_| null()).collect();
    let fds: Vec<_> = files.iter().map(|f| f.as_fd()).collect();
    let mut space = [0u8; rustix::cmsg_space!(ScmRights(4))];
    let mut control = SendAncillaryBuffer::new(&mut space);
    if n > 0 {
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
    }
    rustix::net::sendmsg(
        sock,
        &[std::io::IoSlice::new(bytes)],
        &mut control,
        SendFlags::NOSIGNAL,
    )
    .unwrap();
}

// ------------------------------------------------------- not dumpable

/// Set in the environment of a copy of this test binary that runs
/// [`child_clears_the_dumpable_attribute`] as the process under test.
const CHILD_ENV: &str = "PEZATE_SETUP_DRAW_TEST_CHILD";

/// Not a test of its own: the process that
/// [`the_dumpable_attribute_is_cleared_as_proc_shows`] looks at. It
/// calls [`not_dumpable`], says so on stdout and waits for the end of
/// stdin.
#[test]
fn child_clears_the_dumpable_attribute() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    not_dumpable().unwrap();
    let mut out = std::io::stdout();
    out.write_all(b"\nNOT-DUMPABLE\n").unwrap();
    out.flush().unwrap();
    let mut rest = Vec::new();
    let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut rest);
}

#[test]
fn the_dumpable_attribute_is_cleared_as_proc_shows() {
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::MetadataExt;
    use std::process::{Command, Stdio};
    let me = std::fs::metadata("/proc/self/status").unwrap().uid();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::child_clears_the_dumpable_attribute",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let status = format!("/proc/{}/status", child.id());
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let said = lines.any(|l| l.unwrap() == "NOT-DUMPABLE");
    assert!(said, "the child did not get as far as the call");
    // proc(5): the files of a process that is not dumpable are owned by
    // root. As root itself the test cannot tell the difference.
    let owner = std::fs::metadata(&status).unwrap().uid();
    // The launcher's own reading of /proc, with the test's uid in the
    // place of pezate-setup's.
    let seen = root::procs::not_dumpable(std::path::Path::new("/proc"), child.id(), me, 0);
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    if me == 0 {
        eprintln!("run as root: the owner of /proc/<pid>/status tells nothing");
        return;
    }
    assert_eq!(owner, 0, "the process stayed dumpable");
    assert!(seen);
}

#[test]
fn a_start_that_is_not_the_launcher_s_is_refused() {
    // The test process itself: fd 0 and fd 1 are not one socket (and it
    // may have supplementary groups, or be root).
    assert_eq!(started_lowered(), Err(()));
}

// ------------------------------------------------------- the contract

#[test]
fn the_tags_limits_and_languages_are_the_launchers() {
    assert_eq!(PROTOCOL, root::draw::PROTOCOL);
    for (ours, theirs) in [
        (DUMPABLE, root::draw::DUMPABLE),
        (HELLO, root::draw::HELLO),
        (READY, root::draw::READY),
        (STOP, root::draw::STOP),
    ] {
        assert_eq!(ours, theirs);
        assert_eq!(limit(ours), root::draw::limit(theirs));
        assert!(limit(ours).is_some());
    }
    assert_eq!(limit(*b"BNDL"), None);
    assert_eq!(root::draw::limit(*b"BNDL"), None);
    assert_eq!(LANGS, root::args::LANGS);
    // Every HELO the launcher can send is read, and fits.
    for lang in root::args::LANGS {
        let p = root::draw::hello_payload(lang);
        assert!(p.len() <= HELLO_MAX);
        assert_eq!(hello_language(p.as_bytes()), Some(*lang));
    }
    // Every reason is a reason code of the launcher's form.
    for r in stop::ALL {
        assert!(root::ctl::reason_ok(r.as_bytes()), "{r}");
        assert!(r.len() <= STOP_MAX);
    }
}

#[test]
fn the_front_s_hello_is_not_this_role_s() {
    // The front's protocol word does not pass here: a HELO meant for the
    // front (which carries the AI socket) is never taken.
    let p = root::ctl::hello_payload("en");
    assert_eq!(hello_language(p.as_bytes()), None);
    for bad in [
        "pezate-setup-draw/1",
        "pezate-setup-draw/1 lang=",
        "pezate-setup-draw/1 lang=xx",
        "pezate-setup-draw/1 lang=en ",
        "pezate-setup-draw/1  lang=en",
        "pezate-setup-draw/2 lang=en",
        "pezate-setup-draw/1 lang=EN",
    ] {
        assert_eq!(hello_language(bad.as_bytes()), None, "{bad}");
    }
    assert_eq!(hello_language(b"pezate-setup-draw/1 lang=\xff"), None);
}

#[test]
fn the_launcher_starts_the_role_where_the_pages_can_be_shown() {
    use pezate_term::{can_full_screen, Size, MIN_SIZE};
    assert_eq!(root::draw::MIN_COLUMNS, MIN_SIZE.cols);
    assert_eq!(root::draw::MIN_ROWS, MIN_SIZE.rows);
    // The launcher's rule is the pages' own rule for every TERM that
    // passed the launcher's character rule.
    for term in [None, Some("xterm-256color"), Some("linux"), Some("dumb")] {
        for size in [
            None,
            Some((80, 24)),
            Some((79, 24)),
            Some((80, 23)),
            Some((200, 60)),
        ] {
            let pages = can_full_screen(term, size.map(|(cols, rows)| Size { cols, rows }));
            assert_eq!(
                root::draw::wanted(term, size, true),
                pages,
                "{term:?} {size:?}"
            );
            assert!(!root::draw::wanted(term, size, false));
        }
    }
}

// ------------------------------------------------------ what it is given

#[test]
fn only_path_and_term_may_be_in_the_environment() {
    let names = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
    assert!(env_ok(&names(&[])));
    assert!(env_ok(&names(&["PATH"])));
    assert!(env_ok(&names(&["PATH", "TERM"])));
    assert!(!env_ok(&names(&["PATH", "TERM", "LD_PRELOAD"])));
    assert!(!env_ok(&names(&["path"])));
}

#[test]
fn a_descriptor_above_2_is_seen() {
    let proc = tmp("fds");
    let fd = proc.join("self").join("fd");
    std::fs::create_dir_all(&fd).unwrap();
    for n in ["0", "1", "2"] {
        std::fs::write(fd.join(n), b"").unwrap();
    }
    assert_eq!(extra_fds(&proc), Ok(vec![]));
    std::fs::write(fd.join("7"), b"").unwrap();
    std::fs::write(fd.join("3"), b"").unwrap();
    assert_eq!(extra_fds(&proc), Ok(vec![3, 7]));
    // A name that is not a number: not the process file system.
    std::fs::write(fd.join("x"), b"").unwrap();
    assert_eq!(extra_fds(&proc), Err(()));
    // No such directory.
    assert_eq!(extra_fds(&proc.join("none")), Err(()));
    std::fs::remove_dir_all(&proc).unwrap();
}

#[test]
fn the_real_listing_leaves_out_its_own_descriptor_and_sees_a_new_one() {
    let proc = std::path::Path::new("/proc");
    let before = extra_fds(proc).unwrap();
    let held = null();
    let after = extra_fds(proc).unwrap();
    // Other tests open and close descriptors meanwhile; the one held
    // here is in the second listing in any case.
    use std::os::fd::AsRawFd;
    assert!(after.contains(&held.as_raw_fd()), "{before:?} {after:?}");
}

// ------------------------------------------------------------- HELO

#[test]
fn hello_takes_exactly_one_descriptor() {
    // As the launcher sends it.
    let (launcher, role) = pair();
    let tty = null();
    root::real::send_draw_hello(&launcher, "ja", &tty).unwrap();
    let hello = receive_hello(role.as_fd(), soon()).unwrap();
    assert_eq!(hello.language, "ja");
    let a = rustix::fs::fstat(&hello.tty).unwrap();
    let b = rustix::fs::fstat(&tty).unwrap();
    assert_eq!((a.st_dev, a.st_ino), (b.st_dev, b.st_ino));
    // The descriptor does not survive an exec.
    let flags = rustix::io::fcntl_getfd(&hello.tty).unwrap();
    assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));

    // None, two (as the front is sent: the terminal and the AI socket),
    // three (the control message is cut short).
    let good = frame(HELLO, b"pezate-setup-draw/1 lang=en");
    for n in [0, 2, 3] {
        let (launcher, role) = pair();
        send_with_fds(&launcher, &good, n);
        assert_eq!(
            receive_hello(role.as_fd(), soon()).unwrap_err(),
            HelloError::Protocol,
            "{n} descriptors"
        );
    }
    // The control case once more with one descriptor.
    let (launcher, role) = pair();
    send_with_fds(&launcher, &good, 1);
    assert_eq!(receive_hello(role.as_fd(), soon()).unwrap().language, "en");
}

#[test]
fn a_message_whose_control_data_was_cut_is_refused_at_once() {
    // Only the first four bytes of the frame arrive, with sixteen
    // descriptors: far more than the control data has room for (two,
    // and what the alignment of the buffer adds), so recvmsg(2) sets
    // MSG_CTRUNC. The refusal comes from that flag, before the rest of
    // the frame is waited for: a refusal by the number of descriptors
    // would first wait for the other bytes and end as Io.
    let good = frame(HELLO, b"pezate-setup-draw/1 lang=en");
    let (launcher, role) = pair();
    {
        let files: Vec<OwnedFd> = (0..16).map(|_| null()).collect();
        let fds: Vec<_> = files.iter().map(|f| f.as_fd()).collect();
        let mut space = [0u8; rustix::cmsg_space!(ScmRights(16))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        rustix::net::sendmsg(
            &launcher,
            &[std::io::IoSlice::new(&good[..4])],
            &mut control,
            SendFlags::NOSIGNAL,
        )
        .unwrap();
    }
    let started = Instant::now();
    assert_eq!(
        receive_hello(role.as_fd(), soon()).unwrap_err(),
        HelloError::Protocol
    );
    assert!(started.elapsed() < Duration::from_secs(2), "it waited");
    // The control case: the same four bytes with two descriptors are
    // not cut; the rest of the frame is waited for until the deadline.
    let (launcher, role) = pair();
    send_with_fds(&launcher, &good[..4], 2);
    let short = Instant::now() + Duration::from_millis(300);
    assert_eq!(
        receive_hello(role.as_fd(), short).unwrap_err(),
        HelloError::Io
    );
    drop(launcher);
    // The flag's value is recvmsg(2)'s on Linux.
    assert_eq!(MSG_CTRUNC, 0x8);
}

#[test]
fn the_front_s_hello_with_the_ai_socket_is_refused() {
    // What the launcher sends the front: two descriptors, the second
    // the AI socket. This role takes neither.
    let (launcher, role) = pair();
    let (ai, _other) = pair();
    root::real::send_hello(&launcher, "en", &null(), &ai).unwrap();
    assert_eq!(
        receive_hello(role.as_fd(), soon()).unwrap_err(),
        HelloError::Protocol
    );
}

#[test]
fn hello_refuses_another_frame() {
    let cases: Vec<(Vec<u8>, HelloError)> = vec![
        (
            frame(*b"FACT", b"pezate-setup-draw/1 lang=en"),
            HelloError::Protocol,
        ),
        (
            frame(HELLO, b"pezate-setup-ctl/1 lang=en"),
            HelloError::Protocol,
        ),
        (
            frame(HELLO, b"pezate-setup-draw/1 lang=tlh"),
            HelloError::Protocol,
        ),
        (frame(HELLO, &[b'a'; HELLO_MAX + 1]), HelloError::Protocol),
        // A length far over the limit is refused before anything of the
        // payload is read.
        (
            {
                let mut f = HELLO.to_vec();
                f.extend(u32::MAX.to_be_bytes());
                f
            },
            HelloError::Protocol,
        ),
    ];
    for (bytes, want) in cases {
        let (launcher, role) = pair();
        send_with_fds(&launcher, &bytes, 1);
        assert_eq!(receive_hello(role.as_fd(), soon()).unwrap_err(), want);
    }
    // The launcher went away, before the frame and inside it.
    let (launcher, role) = pair();
    drop(launcher);
    assert_eq!(
        receive_hello(role.as_fd(), soon()).unwrap_err(),
        HelloError::Io
    );
    let (launcher, role) = pair();
    send_with_fds(
        &launcher,
        &frame(HELLO, b"pezate-setup-draw/1 lang=en")[..12],
        1,
    );
    drop(launcher);
    assert_eq!(
        receive_hello(role.as_fd(), soon()).unwrap_err(),
        HelloError::Io
    );
    // Nothing comes: the wait ends at the deadline.
    let (_launcher, role) = pair();
    let t = Instant::now();
    assert_eq!(
        receive_hello(role.as_fd(), t + Duration::from_millis(50)).unwrap_err(),
        HelloError::Io
    );
    assert!(t.elapsed() < Duration::from_secs(5));
}

// ------------------------------------------------------- the terminal

/// The master side of a new pseudoterminal with the given size, or
/// `None` where none can be opened (the test then covers less).
fn pty(cols: u16, rows: u16) -> Option<OwnedFd> {
    let fd: OwnedFd = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/ptmx")
        .ok()?
        .into();
    let mut size = rustix::termios::tcgetwinsize(&fd).ok()?;
    size.ws_col = cols;
    size.ws_row = rows;
    rustix::termios::tcsetwinsize(&fd, size).ok()?;
    rustix::termios::isatty(&fd).then_some(fd)
}

#[test]
fn a_descriptor_that_is_no_terminal_cannot_draw() {
    assert_eq!(can_draw(&null(), Some("xterm")), Err(stop::NOT_A_TERMINAL));
    let (a, _b) = pair();
    assert_eq!(can_draw(&a, Some("xterm")), Err(stop::NOT_A_TERMINAL));
}

#[test]
fn the_terminal_must_fit_the_pages() {
    let Some(tty) = pty(80, 24) else {
        eprintln!("no pseudoterminal here: not checked");
        return;
    };
    assert_eq!(can_draw(&tty, Some("xterm-256color")), Ok(()));
    assert_eq!(can_draw(&tty, Some("dumb")), Err(stop::NO_FULL_SCREEN));
    assert_eq!(can_draw(&tty, Some("")), Err(stop::NO_FULL_SCREEN));
    assert_eq!(can_draw(&tty, None), Err(stop::NO_FULL_SCREEN));
    let small = pty(79, 24).unwrap();
    assert_eq!(can_draw(&small, Some("xterm")), Err(stop::NO_FULL_SCREEN));
    let short = pty(80, 23).unwrap();
    assert_eq!(can_draw(&short, Some("xterm")), Err(stop::NO_FULL_SCREEN));
}

// ------------------------------------------------------------ the end

#[test]
fn it_waits_until_the_launcher_closes_the_socket() {
    let (launcher, role) = pair();
    drop(launcher);
    assert!(wait_closed(role.as_fd(), soon()));
    // No frame is defined after REDY: anything that comes is not an
    // order to go on.
    let (launcher, role) = pair();
    FdIo(launcher.as_fd())
        .write_all(&frame(*b"PAGE", b""))
        .unwrap();
    assert!(!wait_closed(role.as_fd(), soon()));
    // The time runs out.
    let (_launcher, role) = pair();
    assert!(!wait_closed(
        role.as_fd(),
        Instant::now() + Duration::from_millis(50)
    ));
}

#[test]
fn a_frame_over_its_limit_is_not_written() {
    let mut out = Vec::new();
    assert!(write_frame(&mut out, STOP, &[b'a'; STOP_MAX + 1]).is_err());
    assert!(write_frame(&mut out, READY, b"x").is_err());
    assert!(write_frame(&mut out, *b"BNDL", b"").is_err());
    assert!(out.is_empty());
    write_frame(&mut out, DUMPABLE, PROTOCOL.as_bytes()).unwrap();
    assert_eq!(out, frame(DUMPABLE, b"pezate-setup-draw/1"));
    // The launcher's reader takes it.
    let (tag, payload) =
        root::draw::read_frame(&mut out.as_slice(), &[root::draw::DUMPABLE]).unwrap();
    assert_eq!(tag, DUMPABLE);
    assert_eq!(payload, PROTOCOL.as_bytes());
}

// ------------------------------------------------------ run, in order

/// `run` with the test's own `/proc` replaced by a listing of fd 0 to 2
/// (and `extra` more), over a socket pair. Returns the status and what
/// the launcher's end received.
fn run_with(
    args: usize,
    env: &[&str],
    term: Option<&str>,
    extra: &[&str],
    send: impl FnOnce(&OwnedFd),
) -> (u8, Vec<u8>) {
    let proc = tmp("run");
    let fd = proc.join("self").join("fd");
    std::fs::create_dir_all(&fd).unwrap();
    for n in ["0", "1", "2"].iter().chain(extra) {
        std::fs::write(fd.join(n), b"").unwrap();
    }
    let (launcher, role) = pair();
    send(&launcher);
    // Closed for writing only: what the role wrote is read below.
    rustix::net::shutdown(&launcher, rustix::net::Shutdown::Write).unwrap();
    let names: Vec<OsString> = env.iter().map(OsString::from).collect();
    let status = run(args, &names, term, &proc, role.as_fd(), role.as_fd());
    drop(role);
    // To the end of the stream; a role that went away with input unread
    // ends it with a reset, after what it wrote.
    let mut got = Vec::new();
    let mut buf = [0u8; 256];
    while let Ok(n @ 1..) = rustix::io::read(&launcher, &mut buf) {
        got.extend_from_slice(&buf[..n]);
    }
    std::fs::remove_dir_all(&proc).unwrap();
    (status, got)
}

#[test]
fn nothing_is_sent_when_it_was_given_more_than_the_socket() {
    let hello = |l: &OwnedFd| send_with_fds(l, &frame(HELLO, b"pezate-setup-draw/1 lang=en"), 1);
    // An argument, another environment variable, a descriptor above 2.
    assert_eq!(
        run_with(1, &["PATH"], Some("xterm"), &[], hello),
        (2, vec![])
    );
    assert_eq!(
        run_with(0, &["PATH", "AI_SOCKET"], Some("xterm"), &[], hello),
        (2, vec![])
    );
    assert_eq!(
        run_with(0, &["PATH"], Some("xterm"), &["3"], hello),
        (2, vec![])
    );
}

#[test]
fn it_says_dumpable_then_ready_or_why_not() {
    let dmps = frame(DUMPABLE, PROTOCOL.as_bytes());
    // No HELO: DMPS only.
    assert_eq!(
        run_with(0, &["PATH"], Some("xterm"), &[], |_| {}),
        (2, dmps.clone())
    );
    // HELO with two descriptors: nothing after DMPS.
    let (status, got) = run_with(0, &["PATH", "TERM"], Some("xterm"), &[], |l| {
        send_with_fds(l, &frame(HELLO, b"pezate-setup-draw/1 lang=en"), 2);
    });
    assert_eq!((status, got), (2, dmps.clone()));
    // The descriptor is no terminal.
    let (status, got) = run_with(0, &["PATH", "TERM"], Some("xterm"), &[], |l| {
        send_with_fds(l, &frame(HELLO, b"pezate-setup-draw/1 lang=en"), 1);
    });
    let mut want = dmps.clone();
    want.extend(frame(STOP, b"not_a_terminal"));
    assert_eq!((status, got), (1, want));

    let Some(tty) = pty(100, 30) else {
        eprintln!("no pseudoterminal here: not checked");
        return;
    };
    let send_tty = |l: &OwnedFd| root::real::send_draw_hello(l, "de", &tty).unwrap();
    // TERM does not allow the pages.
    let (status, got) = run_with(0, &["PATH", "TERM"], Some("dumb"), &[], send_tty);
    let mut want = dmps.clone();
    want.extend(frame(STOP, b"no_full_screen"));
    assert_eq!((status, got), (1, want));
    // Ready; the launcher's end is closed for writing: the end.
    let (status, got) = run_with(0, &["PATH", "TERM"], Some("xterm"), &[], send_tty);
    let mut want = dmps.clone();
    want.extend(frame(READY, b""));
    assert_eq!((status, got), (0, want));
    // Ready, then something that is not the end.
    let (status, got) = run_with(0, &["PATH", "TERM"], Some("xterm"), &[], |l| {
        send_tty(l);
        FdIo(l.as_fd()).write_all(&frame(*b"PAGE", b"")).unwrap();
    });
    assert_eq!(status, 2);
    assert!(got.ends_with(&frame(READY, b"")));
}

// ------------------------------------------------------------ the crate

#[test]
fn dependencies_stay_small() {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .unwrap();
    let doc: toml::Table = text.parse().unwrap();
    let deps: Vec<&str> = doc["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        deps,
        [
            "pezate-i18n",
            "pezate-render",
            "pezate-review",
            "pezate-review-read",
            "pezate-term",
            "rustix"
        ]
    );
}

#[test]
fn nothing_of_the_ai_side_or_of_root_is_linked() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates = here.parent().unwrap();
    let lock: toml::Table = std::fs::read_to_string(crates.parent().unwrap().join("Cargo.lock"))
        .unwrap()
        .parse()
        .unwrap();
    let packages = lock["package"].as_array().unwrap();
    // The normal dependencies of a crate: from its own manifest for a
    // workspace crate (Cargo.lock lists a workspace crate's
    // dev-dependencies too), from Cargo.lock for a registry crate (which
    // lists no dev-dependencies).
    let deps_of = |name: &str| -> Vec<String> {
        let manifest = crates.join(name).join("Cargo.toml");
        if manifest.exists() {
            let doc: toml::Table = std::fs::read_to_string(manifest).unwrap().parse().unwrap();
            return doc
                .get("dependencies")
                .and_then(|d| d.as_table())
                .map(|t| t.keys().cloned().collect())
                .unwrap_or_default();
        }
        packages
            .iter()
            .filter(|p| p["name"].as_str() == Some(name))
            .flat_map(|p| {
                p.get("dependencies")
                    .and_then(|d| d.as_array())
                    .cloned()
                    .unwrap_or_default()
            })
            .filter_map(|d| d.as_str().map(|s| s.split(' ').next().unwrap().to_string()))
            .collect()
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut todo = vec!["pezate-setup-draw".to_string()];
    while let Some(n) = todo.pop() {
        if seen.insert(n.clone()) {
            todo.extend(deps_of(&n));
        }
    }
    assert!(seen.contains("pezate-term"));
    for banned in [
        "pezate-setup-front",
        "pezate-setup-ai",
        "pezate-setup-proposal",
        "pezate-setup-inspect",
        "pezate-setup-root",
        "pezate-ai-client",
        "pezate-config",
        "pezate-config-apply",
        "pezate-ipc",
        "pezate-exec",
        "pezate-notify",
        "openssl",
        "openssl-sys",
        "serde_json",
    ] {
        assert!(!seen.contains(banned), "{banned}");
    }
    // And the launcher's crate links nothing that draws.
    let mut seen = std::collections::BTreeSet::new();
    let mut todo = vec!["pezate-setup-root".to_string()];
    while let Some(n) = todo.pop() {
        if seen.insert(n.clone()) {
            todo.extend(deps_of(&n));
        }
    }
    for banned in ["pezate-setup-draw", "pezate-setup-screen", "pezate-term"] {
        assert!(!seen.contains(banned), "{banned}");
    }
}

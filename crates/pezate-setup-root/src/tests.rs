// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::account::{check_setup_user, check_sudo, Human, SetupUser};
use crate::approver::{self, KeyMode, KeyState};
use crate::ctl::{self, ReadError};
use crate::flow::{run, End, Host};
use crate::lower::{self, Creds, Ids, Role};
use crate::secret::Secret;
use crate::stop::{stop_all, Stopper};
use crate::{args, draw, procs, real, Paths, ALREADY_DONE_LINE};

mod keypass;
mod pause;
mod screen;
mod stop_detail;

/// A synthetic API key (never a real one).
const KEY: &str = "sk-test-0123456789abcdefSYNTHETIC";

fn os(v: &[&str]) -> Vec<OsString> {
    v.iter().map(OsString::from).collect()
}

const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\n\
    alice:x:1000:1000:Alice:/home/alice:/bin/bash\n\
    pezate-setup:x:991:991:pezate setup (unprivileged children):/:/usr/sbin/nologin\n";
const GROUP: &str = "root:x:0:\nsudo:x:27:alice\nalice:x:1000:\npezate-setup:x:991:\n";

fn user() -> SetupUser {
    SetupUser { uid: 991, gid: 991 }
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "pezate-setup-root-{}-{}-{name}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

// ---------------------------------------------------------------- argv

#[test]
fn argv_takes_exactly_one_language() {
    for l in args::LANGS {
        assert_eq!(args::parse(&os(&[l])), Ok(*l));
    }
    for bad in [
        &[][..],
        &["en", "en"][..],
        &["EN"][..],
        &["english"][..],
        &["--lang", "en"][..],
        &[""][..],
        &["en "][..],
        &["ja", "--dry-run"][..],
    ] {
        assert_eq!(args::parse(&os(bad)), Err("usage"), "{bad:?}");
    }
    use std::os::unix::ffi::OsStringExt;
    assert_eq!(
        args::parse(&[OsString::from_vec(vec![b'e', 0xff])]),
        Err("usage")
    );
}

#[test]
fn term_is_passed_only_in_its_character_rule() {
    assert!(args::term_ok("xterm-256color"));
    assert!(args::term_ok("screen.xterm+x_1"));
    assert!(!args::term_ok(""));
    assert!(!args::term_ok("xterm;rm"));
    assert!(!args::term_ok("x\u{1b}[2J"));
    assert!(!args::term_ok(&"a".repeat(65)));
}

// ------------------------------------------------------ pezate-setup

#[test]
fn the_setup_user_as_the_package_creates_it_passes() {
    assert_eq!(check_setup_user(PASSWD, GROUP), Ok(user()));
}

#[test]
fn every_other_form_of_the_setup_user_is_refused() {
    let line = "pezate-setup:x:991:991:pezate setup (unprivileged children):/:/usr/sbin/nologin";
    let cases: Vec<(String, String, &str)> = vec![
        // No such user.
        (PASSWD.replace(line, ""), GROUP.into(), "missing"),
        // Twice.
        (format!("{PASSWD}{line}\n"), GROUP.into(), "twice"),
        // Not a system uid.
        (
            PASSWD.replace(":991:991:", ":99:991:"),
            GROUP.into(),
            "uid 99",
        ),
        (
            PASSWD.replace(":991:991:", ":1000:991:"),
            GROUP.into(),
            "uid 1000",
        ),
        (
            PASSWD.replace(":991:991:", ":0:991:"),
            GROUP.into(),
            "uid 0",
        ),
        // Primary gid outside the system range.
        (
            PASSWD.replace(":991:991:", ":991:1000:"),
            GROUP.replace(":991:", ":1000:"),
            "gid 1000",
        ),
        // Another user shares the uid.
        (
            format!("{PASSWD}other:x:991:991::/:/usr/sbin/nologin\n"),
            GROUP.into(),
            "shared uid",
        ),
        // Home and shell exactly as sysusers writes them.
        (
            PASSWD.replace(":/:/usr/sbin/nologin", ":/nonexistent:/usr/sbin/nologin"),
            GROUP.into(),
            "home",
        ),
        (
            PASSWD.replace(":/:/usr/sbin/nologin", ":/:/bin/bash"),
            GROUP.into(),
            "login shell",
        ),
        (
            PASSWD.replace(":/:/usr/sbin/nologin", ":/:/bin/false"),
            GROUP.into(),
            "other shell",
        ),
        (
            PASSWD.replace(":/:/usr/sbin/nologin", ":/:"),
            GROUP.into(),
            "empty shell",
        ),
        // The group.
        (
            PASSWD.into(),
            GROUP.replace("pezate-setup:x:991:", ""),
            "no group",
        ),
        (
            PASSWD.into(),
            GROUP.replace("pezate-setup:x:991:", "pezate-other:x:991:"),
            "group name",
        ),
        (
            PASSWD.into(),
            GROUP.replace("pezate-setup:x:991:", "pezate-setup:x:991:alice"),
            "group member",
        ),
        (
            PASSWD.into(),
            format!("{GROUP}second:x:991:\n"),
            "shared gid",
        ),
        (
            PASSWD.into(),
            format!("{GROUP}pezate-setup:x:992:\n"),
            "group twice",
        ),
        // A supplementary group.
        (
            PASSWD.into(),
            GROUP.replace("sudo:x:27:alice", "sudo:x:27:alice,pezate-setup"),
            "supplementary",
        ),
        (
            PASSWD.into(),
            format!("{GROUP}adm:x:4:pezate-setup\n"),
            "supplementary adm",
        ),
        // A line we cannot read.
        (
            format!("{PASSWD}+::::::\n"),
            GROUP.into(),
            "broken passwd line",
        ),
        (
            PASSWD.into(),
            format!("{GROUP}broken\n"),
            "broken group line",
        ),
    ];
    for (p, g, why) in cases {
        assert_eq!(check_setup_user(&p, &g), Err("setup_user_invalid"), "{why}");
    }
}

#[test]
fn a_refused_account_line_is_named_by_its_number_and_file_only() {
    use crate::account::{check_setup_user_at, AccountFile, LineFault};
    let line = "pezate-setup:x:991:991:pezate setup (unprivileged children):/:/usr/sbin/nologin";
    // PASSWD has 3 lines; an empty line counts in the numbering.
    type At = Option<(AccountFile, usize, LineFault)>;
    let cases: Vec<(String, String, At)> = vec![
        (
            format!("{PASSWD}\n+::::::\n"),
            GROUP.into(),
            Some((AccountFile::Passwd, 5, LineFault::Malformed)),
        ),
        (
            PASSWD.replace("alice:x:1000:1000:", "alice:x:10a0:1000:"),
            GROUP.into(),
            Some((AccountFile::Passwd, 2, LineFault::Malformed)),
        ),
        (
            PASSWD.replace("alice:x:1000:1000:", "alice:x:1000:-1:"),
            GROUP.into(),
            Some((AccountFile::Passwd, 2, LineFault::Malformed)),
        ),
        (
            format!("{PASSWD}{line}\n"),
            GROUP.into(),
            Some((AccountFile::Passwd, 4, LineFault::Duplicate)),
        ),
        (
            format!("{PASSWD}mallory-secret-name:x:991:991::/:/usr/sbin/nologin\n"),
            GROUP.into(),
            Some((AccountFile::Passwd, 4, LineFault::Duplicate)),
        ),
        (
            PASSWD.into(),
            format!("{GROUP}broken\n"),
            Some((AccountFile::Group, 5, LineFault::Malformed)),
        ),
        (
            PASSWD.into(),
            format!("{GROUP}mallory-secret-name:x:991:\n"),
            Some((AccountFile::Group, 5, LineFault::Duplicate)),
        ),
        (
            PASSWD.into(),
            format!("{GROUP}pezate-setup:x:992:\n"),
            Some((AccountFile::Group, 5, LineFault::Duplicate)),
        ),
        // Other refusals name no line.
        (
            PASSWD.replace(":/:/usr/sbin/nologin", ":/:/bin/bash"),
            GROUP.into(),
            None,
        ),
        (
            PASSWD.into(),
            GROUP.replace("pezate-setup:x:991:", "pezate-setup:x:991:alice"),
            None,
        ),
    ];
    for (p, g, want) in cases {
        let e = check_setup_user_at(&p, &g).unwrap_err();
        assert_eq!(e.code, "setup_user_invalid");
        assert_eq!(e.at, want, "{p}{g}");
        match (e.line(), want) {
            (None, None) => {}
            (Some(l), Some((file, n, _))) => {
                let start = format!("pezate-setup-root: line {n} of {} ", file.path());
                assert!(l.starts_with(&start), "{l}");
                assert!(!l.contains("mallory") && !l.contains("alice"), "{l}");
                assert!(l.is_ascii());
            }
            other => panic!("{other:?}"),
        }
    }
    // The launcher prints the line and refuses with the same code.
    let mut h = Fake::new();
    h.files.insert(
        h.paths.passwd.clone(),
        Ok(Some(format!("{PASSWD}{line}\n").into_bytes())),
    );
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("setup_user_invalid")
    );
    assert_eq!(
        h.said,
        [format!(
            "pezate-setup-root: line 4 of /etc/passwd{}",
            crate::account::ACCOUNT_LINE_DUPLICATE
        )]
    );
    assert!(!h.children());
}

#[test]
fn every_launcher_code_is_in_the_manual() {
    let page = include_str!("../../../man/pezate.1");
    let plain = page.replace("\\-", "-");
    for (code, status) in crate::CODES {
        assert!(plain.contains(code), "{code}");
        assert!(page.contains(&format!("\n.B {status}\n")), "{status}");
    }
}

#[test]
fn the_persons_name_is_on_exactly_one_passwd_line() {
    use crate::account::{check_person_unique, AccountFile, LineFault};
    // Once: fine.
    assert_eq!(check_person_unique(PASSWD, "alice"), Ok(()));
    // A second line with the name (another uid, or the same): refused at
    // that line, the name never shown.
    for second in [
        "alice:x:1001:1001:Other:/home/other:/bin/bash",
        "alice:x:1000:1000:Alice:/home/alice:/bin/bash",
    ] {
        let p = format!("{PASSWD}{second}\n");
        let e = check_person_unique(&p, "alice").unwrap_err();
        assert_eq!(e.code, "setup_user_invalid");
        assert_eq!(
            e.at,
            Some((AccountFile::Passwd, 4, LineFault::PersonDuplicate))
        );
        let l = e.line().unwrap();
        assert_eq!(
            l,
            format!(
                "pezate-setup-root: line 4 of /etc/passwd{}",
                crate::account::ACCOUNT_LINE_PERSON_DUPLICATE
            )
        );
        assert!(!l.contains("alice") && l.is_ascii(), "{l}");
    }
    // Another name that merely starts the same is not the same name.
    let p = format!("{PASSWD}alice2:x:1001:1001::/home/alice2:/bin/bash\n");
    assert_eq!(check_person_unique(&p, "alice"), Ok(()));
    // Not there at all, or a broken line: refused too.
    assert_eq!(check_person_unique(PASSWD, "bob").unwrap_err().at, None);
    assert_eq!(
        check_person_unique(&format!("{PASSWD}+::::::\n"), "alice")
            .unwrap_err()
            .at,
        Some((AccountFile::Passwd, 4, LineFault::Malformed))
    );

    // The launcher prints the line, refuses with setup_user_invalid and
    // starts nothing.
    let mut h = Fake::new();
    h.files.insert(
        h.paths.passwd.clone(),
        Ok(Some(
            format!("{PASSWD}alice:x:1001:1001::/home/x:/bin/bash\n").into_bytes(),
        )),
    );
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("setup_user_invalid")
    );
    assert_eq!(
        h.said,
        [format!(
            "pezate-setup-root: line 4 of /etc/passwd{}",
            crate::account::ACCOUNT_LINE_PERSON_DUPLICATE
        )]
    );
    assert!(!h.children() && !h.started("hand_off"));
    assert!(!h.said.iter().any(|l| l.contains("alice")));
}

// -------------------------------------------------------- sudo's env

#[test]
fn sudo_variables_are_checked_against_passwd() {
    let ok = check_sudo(Some("1000"), Some("1000"), Some("alice"), PASSWD).unwrap();
    assert_eq!(ok.unwrap().name, "alice");
    assert_eq!(check_sudo(None, None, None, PASSWD), Ok(None));
    assert_eq!(
        check_sudo(Some("0"), Some("0"), Some("root"), PASSWD),
        Ok(None)
    );
    let bad = Err("sudo_env_mismatch");
    assert_eq!(check_sudo(Some("1000"), None, None, PASSWD), bad);
    assert_eq!(check_sudo(None, Some("1000"), Some("alice"), PASSWD), bad);
    assert_eq!(
        check_sudo(Some("1000"), Some("1000"), Some("mallory"), PASSWD),
        bad
    );
    assert_eq!(
        check_sudo(Some("1000"), Some("27"), Some("alice"), PASSWD),
        bad
    );
    assert_eq!(
        check_sudo(Some("1001"), Some("1000"), Some("alice"), PASSWD),
        bad
    );
    assert_eq!(
        check_sudo(Some("+1000"), Some("1000"), Some("alice"), PASSWD),
        bad
    );
    assert_eq!(
        check_sudo(Some("1000 "), Some("1000"), Some("alice"), PASSWD),
        bad
    );
}

// --------------------------------------------------------------- /proc

fn fake_proc(entries: &[(u32, &str)]) -> PathBuf {
    let d = tmp("proc");
    for (pid, status) in entries {
        let p = d.join(pid.to_string());
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("status"), status).unwrap();
    }
    std::fs::create_dir_all(d.join("self")).unwrap();
    std::fs::write(d.join("uptime"), "1 1").unwrap();
    d
}

fn status(uids: [u32; 4]) -> String {
    format!(
        "Name:\tx\nState:\tS (sleeping)\nTracerPid:\t0\nUid:\t{}\t{}\t{}\t{}\nGid:\t0\t0\t0\t0\n",
        uids[0], uids[1], uids[2], uids[3]
    )
}

#[test]
fn proc_lists_every_process_that_carries_the_uid_in_any_field() {
    let d = fake_proc(&[
        (10, &status([0, 0, 0, 0])),
        (11, &status([991, 991, 991, 991])),
        (12, &status([1000, 991, 1000, 1000])),
        (13, &status([1000, 1000, 991, 1000])),
        (14, "Name:\tbroken\n"),
        (15, &status([1000, 1000, 1000, 1000])),
    ]);
    // 14 has no readable Uid line: it counts, so a caller refuses.
    assert_eq!(
        procs::uid_pids(&d, 991, None).unwrap(),
        vec![11, 12, 13, 14]
    );
    assert_eq!(
        procs::uid_pids(&d, 991, Some(11)).unwrap(),
        vec![12, 13, 14]
    );
    assert_eq!(
        procs::status_uids(&status([1, 2, 3, 4])),
        Some([1, 2, 3, 4])
    );
    assert_eq!(procs::status_uids("Uid:\t1\t2\t3\n"), None);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn not_dumpable_is_read_from_the_owner_of_proc_files() {
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    let other = me.wrapping_add(1);
    let d = fake_proc(&[
        (20, &status([other; 4])),
        (21, &status([other, other, 0, other])),
    ]);
    // The fake files are owned by `me`: with `me` as "root" this is the
    // not-dumpable answer, with any other owner it is the dumpable one.
    assert!(procs::not_dumpable(&d, 20, other, me));
    assert!(!procs::not_dumpable(&d, 20, other, other.wrapping_add(1)));
    assert!(!procs::not_dumpable(&d, 21, other, me), "mixed ids");
    assert!(!procs::not_dumpable(&d, 99, other, me), "no such pid");
    assert!(!procs::not_dumpable(&d, 20, me, me), "a root process");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn a_traced_process_does_not_pass_as_not_dumpable() {
    // A tracer that attached before the attribute was cleared stays
    // attached: the files are root's, and TracerPid names it.
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    let other = me.wrapping_add(1);
    let ok = status([other; 4]);
    let traced = ok.replace("TracerPid:\t0\n", "TracerPid:\t4242\n");
    let no_line = ok.replace("TracerPid:\t0\n", "");
    let two = ok.replace("TracerPid:\t0\n", "TracerPid:\t0\t0\n");
    let word = ok.replace("TracerPid:\t0\n", "TracerPid:\tnone\n");
    assert_ne!(ok, traced);
    let d = fake_proc(&[
        (40, &ok),
        (41, &traced),
        (42, &no_line),
        (43, &two),
        (44, &word),
    ]);
    assert!(procs::not_dumpable(&d, 40, other, me));
    assert!(!procs::not_dumpable(&d, 41, other, me), "traced");
    assert!(!procs::not_dumpable(&d, 42, other, me), "no TracerPid line");
    assert!(!procs::not_dumpable(&d, 43, other, me), "two numbers");
    assert!(!procs::not_dumpable(&d, 44, other, me), "not a number");
    std::fs::remove_dir_all(d).unwrap();

    assert_eq!(procs::status_tracer("TracerPid:\t0\n"), Some(0));
    assert_eq!(procs::status_tracer("Name:\tx\nTracerPid:\t17\n"), Some(17));
    assert_eq!(procs::status_tracer("Name:\tx\n"), None);
    assert_eq!(procs::status_tracer("TracerPid:\t-1\n"), None);
    // The real file has the line, and this test is not traced.
    let real = std::fs::read_to_string("/proc/self/status").unwrap();
    assert_eq!(procs::status_tracer(&real), Some(0));
}

#[test]
fn this_test_process_is_dumpable_by_the_proc_rule() {
    // The real rule on the real /proc: a normal process's files belong to
    // its own uid, so it is not reported as not dumpable.
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    if me == 0 {
        return;
    }
    let pid = std::process::id();
    assert!(!procs::not_dumpable(Path::new("/proc"), pid, me, 0));
}

// ------------------------------------------------------------ protocol

#[test]
fn frames_round_trip_and_unknown_or_oversized_frames_are_refused() {
    let mut buf = Vec::new();
    ctl::write_frame(&mut buf, ctl::DUMPABLE, ctl::PROTOCOL.as_bytes()).unwrap();
    ctl::write_frame(&mut buf, ctl::BUNDLE, KEY.as_bytes()).unwrap();
    let mut r = &buf[..];
    let (t, p) = ctl::read_frame(&mut r, &[ctl::DUMPABLE]).unwrap();
    assert_eq!((t, p.as_ref()), (ctl::DUMPABLE, ctl::PROTOCOL.as_bytes()));
    let (t, p) = ctl::read_frame(&mut r, &[ctl::BUNDLE, ctl::STOP]).unwrap();
    assert_eq!((t, p.as_ref()), (ctl::BUNDLE, KEY.as_bytes()));
    assert_eq!(
        ctl::read_frame(&mut r, &[ctl::BUNDLE]).unwrap_err(),
        ReadError::Closed
    );

    // A tag not allowed here.
    let mut one = Vec::new();
    ctl::write_frame(&mut one, ctl::BUNDLE, b"x").unwrap();
    assert_eq!(
        ctl::read_frame(&mut &one[..], &[ctl::DUMPABLE]).unwrap_err(),
        ReadError::Protocol
    );
    // An unknown tag.
    let mut h = b"EVIL".to_vec();
    h.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        ctl::read_frame(&mut &h[..], &[*b"EVIL"]).unwrap_err(),
        ReadError::Protocol
    );
    // Over the bundle limit: refused before the payload is read.
    let mut big = ctl::BUNDLE.to_vec();
    big.extend_from_slice(&(u32::try_from(crate::BUNDLE_MAX).unwrap() + 1).to_be_bytes());
    assert_eq!(
        ctl::read_frame(&mut &big[..], &[ctl::BUNDLE]).unwrap_err(),
        ReadError::Protocol
    );
    // Cut inside the payload.
    let mut cut = Vec::new();
    ctl::write_frame(&mut cut, ctl::BUNDLE, b"abcdef").unwrap();
    cut.truncate(10);
    assert_eq!(
        ctl::read_frame(&mut &cut[..], &[ctl::BUNDLE]).unwrap_err(),
        ReadError::Closed
    );
    // The dumpable frame has exactly the protocol name as its largest form.
    assert_eq!(ctl::limit(ctl::DUMPABLE), Some(ctl::PROTOCOL.len()));
}

#[test]
fn stop_reasons_are_short_codes() {
    assert!(ctl::reason_ok(b"no_key"));
    assert!(ctl::reason_ok(b"ai_unreachable2"));
    assert!(!ctl::reason_ok(b""));
    assert!(!ctl::reason_ok(b"No_Key"));
    assert!(!ctl::reason_ok(b"no key"));
    assert!(!ctl::reason_ok(b"\x1b[2J"));
    assert!(!ctl::reason_ok("a".repeat(65).as_bytes()));
}

#[test]
fn hello_carries_the_terminal_and_the_ai_socket() {
    use rustix::net::{
        socketpair, AddressFamily, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags,
        SocketFlags, SocketType,
    };
    let pair = || {
        socketpair(
            AddressFamily::UNIX,
            SocketType::STREAM,
            SocketFlags::CLOEXEC,
            None,
        )
        .unwrap()
    };
    let (root, front) = pair();
    let (ai_front, ai_other) = pair();
    let (tty_a, _tty_b) = pair();
    real::send_hello(&root, "ja", &tty_a, &ai_front).unwrap();
    let mut buf = [0u8; 128];
    let mut space = [0u8; rustix::cmsg_space!(ScmRights(2))];
    let mut cmsg = RecvAncillaryBuffer::new(&mut space);
    let got = rustix::net::recvmsg(
        &front,
        &mut [std::io::IoSliceMut::new(&mut buf)],
        &mut cmsg,
        RecvFlags::CMSG_CLOEXEC,
    )
    .unwrap();
    let mut fds = Vec::new();
    for m in cmsg.drain() {
        if let RecvAncillaryMessage::ScmRights(it) = m {
            fds.extend(it);
        }
    }
    assert_eq!(fds.len(), 2);
    let (tag, payload) = ctl::read_frame(&mut &buf[..got.bytes], &[ctl::HELLO]).unwrap();
    assert_eq!(tag, ctl::HELLO);
    assert_eq!(payload.as_ref(), b"pezate-setup-ctl/1 lang=ja");
    // The second descriptor reaches the AI role's end.
    rustix::io::write(&fds[1], b"ping").unwrap();
    let mut r = [0u8; 4];
    rustix::io::read(&ai_other, &mut r).unwrap();
    assert_eq!(&r, b"ping");
}

// ------------------------------------------------------- the bundle pipe

#[test]
fn the_bundle_goes_into_a_pipe_never_a_file() {
    let bundle = format!(r#"{{"schema":"pezate-setup-bundle/1","ai_key":"{KEY}"}}"#);
    let r = real::bundle_pipe(bundle.as_bytes()).unwrap();
    let st = rustix::fs::fstat(&r).unwrap();
    assert_eq!(
        rustix::fs::FileType::from_raw_mode(st.st_mode),
        rustix::fs::FileType::Fifo
    );
    // fd 0 of pezate-config-apply reads the bytes unchanged, then EOF.
    let got = real::read_capped(
        &r,
        crate::BUNDLE_MAX,
        std::time::Instant::now() + Duration::from_secs(5),
    )
    .unwrap();
    assert_eq!(got, bundle.as_bytes());
    // Size limits.
    assert_eq!(real::bundle_pipe(b"").unwrap_err(), "bundle_too_large");
    assert_eq!(
        real::bundle_pipe(&vec![b'x'; crate::BUNDLE_MAX + 1]).unwrap_err(),
        "bundle_too_large"
    );
    // The largest bundle fits without blocking.
    let full = real::bundle_pipe(&vec![b'x'; crate::BUNDLE_MAX]).unwrap();
    drop(full);
}

#[test]
fn the_code_creates_no_file_but_the_lock() {
    // The crate's own sources (tests left out): the only O_CREAT is the
    // lock file, and no std call that writes a file by name is used.
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut creates = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_none_or(|x| x != "rs") || p.ends_with("tests.rs") {
            continue;
        }
        let s = std::fs::read_to_string(&p).unwrap();
        for bad in [
            "fs::write",
            "File::create",
            "OpenOptions",
            "tempfile",
            "memfd",
        ] {
            assert!(!s.contains(bad), "{bad} in {}", p.display());
        }
        creates += s.matches("OFlags::CREATE").count();
    }
    assert_eq!(creates, 1, "only the lock is created");
}

#[test]
fn secret_debug_never_shows_the_bytes() {
    let s = Secret::from_slice(KEY.as_bytes());
    assert!(!format!("{s:?}").contains("sk-test"));
}

// -------------------------------------------------------- owned files

#[test]
fn root_files_are_read_through_no_link_and_only_when_not_writable_by_others() {
    use std::os::unix::fs::PermissionsExt;
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    let d = tmp("files");
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    let f = d.join("pezate.toml");
    std::fs::write(&f, "a = 1\n").unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let path = f.to_str().unwrap();
    // Paths with characters outside the component rule are refused, so
    // only test when the temp dir is a plain path.
    if !path
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c))
    {
        return;
    }
    assert_eq!(
        real::read_owned_file(path, me, 100).unwrap().unwrap(),
        b"a = 1\n"
    );
    assert!(real::read_owned_file(path, me.wrapping_add(1), 100).is_err());
    assert!(real::read_owned_file(path, me, 3).is_err(), "too large");
    assert_eq!(
        real::read_owned_file(d.join("absent").to_str().unwrap(), me, 100),
        Ok(None)
    );
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(
        real::read_owned_file(path, me, 100).is_err(),
        "group-writable"
    );
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    let link = d.join("link.toml");
    std::os::unix::fs::symlink(&f, &link).unwrap();
    assert!(real::read_owned_file(link.to_str().unwrap(), me, 100).is_err());
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn inherited_descriptors_are_found_by_their_cloexec_flag() {
    // This test process opens everything close-on-exec (std does), so a
    // fresh non-cloexec duplicate must be the one found.
    let me = Path::new("/proc");
    let before = real::inherited_fds(me).unwrap();
    let (a, _b) = rustix::pipe::pipe().unwrap();
    let raw = std::os::fd::AsRawFd::as_raw_fd(&a.as_fd());
    let after = real::inherited_fds(me).unwrap();
    assert!(after.contains(&raw), "{after:?}");
    assert!(!before.contains(&raw));
    let ids = real::status_ids(&std::fs::read_to_string("/proc/self/status").unwrap()).unwrap();
    assert_eq!(ids.uids[0], std::fs::metadata("/proc/self").unwrap().uid());
}

// ------------------------------------------------------ the stop sequence

#[derive(Default)]
struct FakeStop {
    log: Vec<&'static str>,
    /// Counts answered by `remaining`, front first; then 0.
    left: VecDeque<Result<usize, ()>>,
    reap_fails: bool,
}

impl Stopper for FakeStop {
    fn kill_known(&mut self) {
        self.log.push("kill");
    }
    fn sweep(&mut self, u: SetupUser) {
        assert_eq!(u, user());
        self.log.push("sweep");
    }
    fn reap_all(&mut self) -> Result<(), ()> {
        self.log.push("reap");
        if self.reap_fails {
            Err(())
        } else {
            Ok(())
        }
    }
    fn remaining(&mut self, uid: u32) -> Result<usize, ()> {
        assert_eq!(uid, 991);
        self.log.push("count");
        self.left.pop_front().unwrap_or(Ok(0))
    }
}

#[test]
fn stop_kills_sweeps_waits_then_counts() {
    let mut s = FakeStop::default();
    assert_eq!(stop_all(&mut s, user()), Ok(()));
    assert_eq!(s.log, ["kill", "sweep", "reap", "count"]);

    // One left the first time, gone the second.
    let mut s = FakeStop {
        left: [Ok(1)].into(),
        ..FakeStop::default()
    };
    assert_eq!(stop_all(&mut s, user()), Ok(()));
    assert_eq!(s.log.len(), 8);
}

#[test]
fn a_process_that_remains_means_setup_child_survived() {
    let mut s = FakeStop {
        left: [Ok(1), Ok(1), Ok(1), Ok(0)].into(),
        ..FakeStop::default()
    };
    assert_eq!(stop_all(&mut s, user()), Err("setup_child_survived"));
    let mut s = FakeStop {
        left: [Err(()), Err(()), Err(())].into(),
        ..FakeStop::default()
    };
    assert_eq!(stop_all(&mut s, user()), Err("setup_child_survived"));
    let mut s = FakeStop {
        reap_fails: true,
        ..FakeStop::default()
    };
    assert_eq!(stop_all(&mut s, user()), Err("setup_child_survived"));
}

// ------------------------------------------------------------ the flow

type Frame = ([u8; 4], Vec<u8>);

struct Fake {
    paths: Paths,
    ids: (u32, u32),
    env: HashMap<&'static str, &'static str>,
    terminals: bool,
    files: HashMap<String, Result<Option<Vec<u8>>, ()>>,
    marker: bool,
    lock: Result<(), &'static str>,
    /// `remaining` answers, in order; then 0. `usize::MAX` stands for
    /// a `/proc` that cannot be read.
    left: VecDeque<usize>,
    /// Whether the draw-only role is started at all (`draw_wanted`).
    draw_wanted: bool,
    /// What `start_draw` answers.
    draw_start: Result<(), ()>,
    /// The frames the draw-only role sends, in order; then it is gone.
    draw_frames: VecDeque<Result<Frame, ReadError>>,
    /// Whether `/proc` shows the draw-only role as not dumpable.
    draw_ok: bool,
    /// The same at the second look, after it said it is ready.
    draw_ok_second: bool,
    /// How many times `draw_not_dumpable` was asked.
    draw_checks: usize,
    /// What `draw_hello` answers.
    draw_hello: Result<(), ()>,
    /// Whether the draw-only role says nothing in the first wait
    /// (`draw_spoke` answers no).
    draw_slow: bool,
    /// Whether `/proc` shows the draw-only role as the only process of
    /// its uid after it said it is ready.
    draw_alone: bool,
    inspect: Result<Vec<u8>, &'static str>,
    frames: VecDeque<Result<Frame, ReadError>>,
    front_ok: bool,
    ai_ok: bool,
    /// What `start_ai` answers.
    ai_start: Result<(), &'static str>,
    /// What `start_ai` answers, in order; then `ai_start`.
    ai_starts: VecDeque<Result<(), &'static str>>,
    /// What `ai_not_dumpable` answers, in order; then `ai_ok`.
    ai_checks: VecDeque<bool>,
    /// What `stop_ai` answers, in order; then `Ok`.
    ai_stop: VecDeque<Result<(), &'static str>>,
    log: Vec<String>,
    said: Vec<String>,
    handed: Option<Vec<u8>>,
    /// The `sudo_uid` the hand-off was given.
    handed_uid: Option<Option<u32>>,
    /// Whether the draw-only role was kept across the hand-off.
    handed_draw: Option<bool>,
    want_term: Option<&'static str>,
    harden_ok: bool,
    config_public: bool,
    restore_ok: bool,
    /// `key_state` answers, in order; then the last one again.
    key_states: VecDeque<Result<KeyState, ()>>,
    /// What the key child does with `-y` (an existing key, and a new
    /// one after it is made).
    key_child: Result<Option<Vec<u8>>, &'static str>,
    /// What the key child does when it makes a key.
    keygen: Result<(), &'static str>,
    /// Whether ssh-keygen is there.
    ssh_keygen: bool,
    /// The public key file the launcher reads.
    user_pub: Result<Vec<u8>, approver::PubReadError>,
    /// The frame put on fd 3.
    launcher: Option<Vec<u8>>,
    /// `inherited_fds` answers this.
    inherited: Result<Vec<i32>, ()>,
    /// `private_key_id` answers, in order; then the last one again.
    key_ids: VecDeque<Result<(u64, u64), ()>>,
    /// How many times `private_key_id` was asked.
    key_id_asked: usize,
    /// `public_key_id` answers this.
    pub_id: Result<(u64, u64), ()>,
    /// `private_key_closed` answers this.
    key_closed: Result<bool, ()>,
    /// `run_keypass` answers, in order; then the last one again.
    keypass: VecDeque<Result<approver::Passphrase, &'static str>>,
    /// `run_keydrop` answers, in order; then the last one again.
    keydrop: VecDeque<Result<approver::KeyDrop, &'static str>>,
    /// Every child of the key step in order, with the uid it ran as
    /// (kept apart from `log`, whose order the key child checks).
    keys: Vec<String>,
    /// What `wait_for_enter` answers once `typed` is used up (Enter
    /// alone: true; end of file: false).
    ready: bool,
    /// How many times `wait_for_enter` first answers with a line that is
    /// not empty.
    typed: u32,
    /// The prompts `wait_for_enter` was given.
    prompts: Vec<String>,
    /// What `set_key_kept` was last given.
    key_kept: bool,
    /// What `say_reason` was given.
    reasons: Vec<String>,
    /// The bytes the person's terminal gets, in order, as the real host
    /// writes them (the resets for a 5-line screen, each line said in
    /// the language set, a prompt and the newline that Enter echoes) and
    /// a marker for each ssh-keygen run and the hand-off.
    screen: Vec<u8>,
    /// The language set with `set_language`.
    lang: pezate_i18n::Lang,
    /// The terminal's width the step's lines are wrapped for (`None`:
    /// unknown, 72 columns).
    columns: Option<usize>,
}

/// A synthetic ed25519 public key (32 bytes of 0x01; never a real one).
const PUBKEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
/// The text of a private key, as a canary: it must never appear in any
/// output, frame or path the launcher takes.
const PRIVATE_CANARY: &str = "PRIVATE-KEY-CANARY-b3BlbnNzaC1rZXktdjEAAAAA";

impl Fake {
    fn new() -> Fake {
        let paths = Paths::production();
        let mut files = HashMap::new();
        files.insert(paths.passwd.clone(), Ok(Some(PASSWD.as_bytes().to_vec())));
        files.insert(paths.group.clone(), Ok(Some(GROUP.as_bytes().to_vec())));
        files.insert(paths.config.clone(), Ok(Some(b"[ai]\n".to_vec())));
        let mut env = HashMap::new();
        env.insert("SUDO_UID", "1000");
        env.insert("SUDO_GID", "1000");
        env.insert("SUDO_USER", "alice");
        env.insert("TERM", "xterm-256color");
        let bundle = format!(r#"{{"ai_key":"{KEY}"}}"#).into_bytes();
        Fake {
            paths,
            ids: (0, 0),
            env,
            terminals: true,
            files,
            marker: false,
            lock: Ok(()),
            left: VecDeque::new(),
            draw_wanted: false,
            draw_start: Ok(()),
            draw_frames: [
                Ok((draw::DUMPABLE, draw::PROTOCOL.as_bytes().to_vec())),
                Ok((draw::READY, Vec::new())),
            ]
            .into(),
            draw_ok: true,
            draw_ok_second: true,
            draw_checks: 0,
            draw_hello: Ok(()),
            draw_slow: false,
            draw_alone: true,
            inspect: Ok(b"{\"schema\":\"pezate-setup-facts/1\"}".to_vec()),
            frames: [
                Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
                Ok((ctl::BUNDLE, bundle)),
            ]
            .into(),
            front_ok: true,
            ai_ok: true,
            ai_start: Ok(()),
            ai_stop: VecDeque::new(),
            ai_starts: VecDeque::new(),
            ai_checks: VecDeque::new(),
            log: Vec::new(),
            said: Vec::new(),
            handed: None,
            handed_uid: None,
            handed_draw: None,
            want_term: Some("xterm-256color"),
            harden_ok: true,
            config_public: true,
            restore_ok: true,
            key_states: [Ok(KeyState::Neither)].into(),
            key_child: Ok(Some(format!("{PUBKEY} pezate-approval\n").into_bytes())),
            keygen: Ok(()),
            ssh_keygen: true,
            user_pub: Ok(format!("{PUBKEY} pezate-approval\n").into_bytes()),
            launcher: None,
            inherited: Ok(Vec::new()),
            key_ids: [Ok((8, 42))].into(),
            key_id_asked: 0,
            pub_id: Ok((8, 43)),
            key_closed: Ok(true),
            keypass: [Ok(approver::Passphrase::Set)].into(),
            keydrop: [Ok(approver::KeyDrop::Done)].into(),
            keys: Vec::new(),
            ready: true,
            typed: 0,
            prompts: Vec::new(),
            key_kept: false,
            reasons: Vec::new(),
            screen: Vec::new(),
            lang: pezate_i18n::Lang::En,
            columns: Some(80),
        }
    }

    fn started(&self, what: &str) -> bool {
        self.log.iter().any(|l| l == what)
    }

    fn children(&self) -> bool {
        ["inspect", "front", "ai", "draw"]
            .iter()
            .any(|c| self.started(c))
    }
}

impl Stopper for Fake {
    fn kill_known(&mut self) {
        self.log.push("kill".into());
    }
    fn sweep(&mut self, u: SetupUser) {
        assert_eq!(u, user());
        self.log.push("sweep".into());
    }
    fn reap_all(&mut self) -> Result<(), ()> {
        self.log.push("reap".into());
        Ok(())
    }
    fn remaining(&mut self, _uid: u32) -> Result<usize, ()> {
        self.log.push("count".into());
        match self.left.pop_front().unwrap_or(0) {
            usize::MAX => Err(()),
            n => Ok(n),
        }
    }
}

impl Host for Fake {
    fn paths(&self) -> &Paths {
        &self.paths
    }
    fn harden(&mut self) -> Result<(), ()> {
        self.log.push("harden".into());
        if self.harden_ok {
            Ok(())
        } else {
            Err(())
        }
    }
    fn inherited_fds(&mut self) -> Result<Vec<i32>, ()> {
        self.log.push("fds".into());
        self.inherited.clone()
    }
    fn ids(&self) -> (u32, u32) {
        self.ids
    }
    fn env(&self, name: &str) -> Option<OsString> {
        assert!(
            ["SUDO_UID", "SUDO_GID", "SUDO_USER", "TERM"].contains(&name),
            "reads {name}"
        );
        self.env.get(name).map(OsString::from)
    }
    fn terminals(&self) -> bool {
        self.terminals
    }
    fn read_root_file(&mut self, path: &str, _max: usize) -> Result<Option<Vec<u8>>, ()> {
        self.log.push(format!("read {path}"));
        self.files.get(path).cloned().unwrap_or(Ok(None))
    }
    fn read_config(&mut self, path: &str, max: usize) -> Result<Option<Vec<u8>>, &'static str> {
        assert_eq!(path, "/etc/pezate/pezate.toml");
        if !self.config_public {
            self.log.push(format!("read {path}"));
            return Err("config_not_public");
        }
        self.read_root_file(path, max)
            .map_err(|()| "config_unreadable")
    }
    fn exists(&mut self, path: &str) -> Result<bool, ()> {
        assert_eq!(path, "/etc/pezate/polkit-applied");
        Ok(self.marker)
    }
    fn lock(&mut self) -> Result<(), &'static str> {
        self.log.push("lock".into());
        self.lock
    }
    fn become_subreaper(&mut self) -> Result<(), ()> {
        self.log.push("subreaper".into());
        Ok(())
    }
    fn save_terminal(&mut self) {
        self.log.push("save".into());
    }
    fn restore_terminal(&mut self, screen: crate::Screen) -> Result<(), ()> {
        self.screen
            .extend_from_slice(&crate::real::reset_bytes(screen, Some(5)));
        self.log.push(match screen {
            crate::Screen::Clear => "restore".into(),
            crate::Screen::Keep => "restore keep".into(),
        });
        if self.restore_ok {
            Ok(())
        } else {
            Err(())
        }
    }
    fn flush_input(&mut self) {
        self.log.push("flush".into());
    }
    fn set_key_kept(&mut self, kept: bool) {
        self.key_kept = kept;
    }
    fn say_reason(&mut self, line: &str) {
        // Kept with the said lines too, so the tests of the texts read
        // them in one list; `reasons` and the log say they were held.
        self.log.push("reason".into());
        self.said.push(line.into());
        self.reasons.push(line.into());
    }
    fn wait_for_enter(&mut self, prompt: &str) -> crate::pause::Waited {
        use crate::pause::Waited;
        self.screen.extend_from_slice(
            crate::texts::step_prompt(self.lang, prompt, self.columns).as_bytes(),
        );
        self.log.push("ready".into());
        self.prompts.push(prompt.into());
        let got = if self.typed > 0 {
            self.typed -= 1;
            Waited::Typed
        } else if self.ready {
            Waited::Enter
        } else {
            Waited::End
        };
        if got != Waited::End {
            // The line end written after a line (nothing typed is
            // echoed, the person's Enter included).
            self.screen.push(b'\n');
        }
        got
    }
    fn run_inspect(&mut self, u: SetupUser) -> Result<Vec<u8>, &'static str> {
        assert_eq!(u, user());
        self.log.push("inspect".into());
        self.inspect.clone()
    }
    fn start_front(&mut self, u: SetupUser, term: Option<&str>) -> Result<(), &'static str> {
        assert_eq!(u, user());
        assert_eq!(term, self.want_term);
        self.log.push("front".into());
        Ok(())
    }
    fn front_recv(
        &mut self,
        allowed: &[[u8; 4]],
        timeout: Duration,
    ) -> Result<([u8; 4], Secret), ReadError> {
        self.log.push(format!("recv {}s", timeout.as_secs()));
        match self.frames.pop_front().unwrap_or(Err(ReadError::Closed)) {
            Ok((tag, p)) if allowed.contains(&tag) => Ok((tag, Secret::from_slice(&p))),
            Ok(_) => Err(ReadError::Protocol),
            Err(e) => Err(e),
        }
    }
    fn front_not_dumpable(&mut self, _: SetupUser) -> bool {
        self.log.push("check front".into());
        self.front_ok
    }
    fn front_send(
        &mut self,
        lang: &str,
        facts: &[u8],
        config: Option<&[u8]>,
    ) -> Result<(), &'static str> {
        assert!(!facts.is_empty());
        assert_eq!(config, Some(&b"[ai]\n"[..]));
        self.log.push(format!("hello {lang}"));
        Ok(())
    }
    fn start_ai(&mut self, _: SetupUser) -> Result<(), &'static str> {
        self.log.push("ai".into());
        self.ai_starts.pop_front().unwrap_or(self.ai_start)
    }
    fn ai_not_dumpable(&mut self, _: SetupUser) -> bool {
        self.log.push("check ai".into());
        self.ai_checks.pop_front().unwrap_or(self.ai_ok)
    }
    fn stop_ai(&mut self, u: SetupUser) -> Result<(), &'static str> {
        assert_eq!(u, user());
        self.log.push("stop ai".into());
        self.ai_stop.pop_front().unwrap_or(Ok(()))
    }
    fn new_ai_socket(&mut self) -> Result<(), &'static str> {
        self.log.push("new ai socket".into());
        Ok(())
    }
    fn front_send_ai(&mut self) -> Result<(), &'static str> {
        self.log.push("send ai".into());
        Ok(())
    }
    fn draw_wanted(&mut self, term: Option<&str>) -> bool {
        assert_eq!(term, self.want_term);
        self.draw_wanted
    }
    fn start_draw(&mut self, u: SetupUser, term: Option<&str>) -> Result<(), ()> {
        assert_eq!(u, user());
        assert_eq!(term, self.want_term);
        self.log.push("draw".into());
        self.draw_start
    }
    fn draw_spoke(&mut self, wait: Duration) -> bool {
        assert_eq!(wait, crate::DRAW_NOTICE_AFTER);
        self.log.push("draw spoke".into());
        !self.draw_slow
    }
    fn draw_recv(
        &mut self,
        allowed: &[[u8; 4]],
        timeout: Duration,
    ) -> Result<([u8; 4], Vec<u8>), ReadError> {
        self.log.push(format!("draw recv {}s", timeout.as_secs()));
        match self
            .draw_frames
            .pop_front()
            .unwrap_or(Err(ReadError::Closed))
        {
            Ok((tag, p))
                if allowed.contains(&tag) && draw::limit(tag).is_some_and(|m| p.len() <= m) =>
            {
                Ok((tag, p))
            }
            Ok(_) => Err(ReadError::Protocol),
            Err(e) => Err(e),
        }
    }
    fn draw_not_dumpable(&mut self, u: SetupUser) -> bool {
        assert_eq!(u, user());
        self.log.push("check draw".into());
        self.draw_checks += 1;
        self.draw_ok && (self.draw_checks < 2 || self.draw_ok_second)
    }
    fn draw_hello(&mut self, lang: &str) -> Result<(), ()> {
        self.log.push(format!("draw hello {lang}"));
        self.draw_hello
    }
    fn draw_alone(&mut self, u: SetupUser) -> bool {
        assert_eq!(u, user());
        self.log.push("draw alone".into());
        self.draw_alone
    }
    fn key_state(&mut self, h: &Human) -> Result<KeyState, ()> {
        self.log.push(format!("key_state {}", h.name));
        if self.key_states.len() > 1 {
            self.key_states.pop_front().unwrap()
        } else {
            self.key_states.front().cloned().unwrap()
        }
    }
    fn ssh_keygen_ok(&mut self) -> bool {
        self.log.push("ssh_keygen".into());
        self.ssh_keygen
    }
    fn private_key_id(&mut self, h: &Human) -> Result<(u64, u64), ()> {
        // Not logged: the key child's own checks of the order look at
        // the log.
        assert_eq!(h.uid, 1000);
        self.key_id_asked += 1;
        if self.key_ids.len() > 1 {
            self.key_ids.pop_front().unwrap()
        } else {
            self.key_ids.front().cloned().unwrap()
        }
    }
    fn run_key_child(&mut self, h: &Human, mode: KeyMode) -> Result<Option<Vec<u8>>, &'static str> {
        // No unprivileged setup child may be alive: the last stop round
        // and the terminal's restore came just before (or, for the check
        // of a new key, the key child that made it).
        // The pause before the first new key is checked on its own.
        let first_create =
            mode == KeyMode::Create && !self.keys.iter().any(|k| k.contains("Create"));
        if first_create {
            // The input was dropped, then came the pause (asked again
            // after each line that was not empty), and nothing else.
            let asked = self.log.iter().rev().take_while(|l| *l == "ready").count();
            let n = self.log.len() - asked;
            assert!(asked >= 1 && self.log[n - 1] == "flush", "{:?}", self.log);
        }
        let last: Vec<&str> = self
            .log
            .iter()
            .rev()
            .filter(|l| *l != "flush" && *l != "ready")
            .take(3)
            .map(String::as_str)
            .collect();
        let made = format!("key_child {} Create", h.uid);
        let after_keygen = mode == KeyMode::Check && last[..2] == ["restore keep", made.as_str()];
        // ssh-keygen asked again after a new key with no passphrase was
        // deleted.
        let again =
            mode == KeyMode::Create && self.keys.last().is_some_and(|k| k.starts_with("keydrop "));
        if !after_keygen && !again {
            assert_eq!(last, [&format!("key_state {}", h.name), "restore", "count"]);
        }
        self.log.push(format!("key_child {} {mode:?}", h.uid));
        self.keys.push(format!("key_child {} {mode:?}", h.uid));
        self.screen
            .extend_from_slice(format!("<ssh-keygen {mode:?}>").as_bytes());
        match mode {
            KeyMode::Create => self.keygen.map(|()| None),
            KeyMode::Check => self.key_child.clone(),
        }
    }
    fn public_key_id(&mut self, h: &Human) -> Result<(u64, u64), ()> {
        assert_eq!(h.uid, 1000);
        self.pub_id
    }
    fn private_key_closed(&mut self, h: &Human) -> Result<bool, ()> {
        assert_eq!(h.uid, 1000);
        self.key_closed
    }
    fn run_keypass(&mut self, h: &Human) -> Result<approver::Passphrase, &'static str> {
        self.keys.push(format!("keypass {}", h.uid));
        if self.keypass.len() > 1 {
            self.keypass.pop_front().unwrap()
        } else {
            *self.keypass.front().unwrap()
        }
    }
    fn run_keydrop(
        &mut self,
        h: &Human,
        ids: approver::KeyIds,
    ) -> Result<approver::KeyDrop, &'static str> {
        let (p, q) = (ids.private, ids.public);
        self.keys
            .push(format!("keydrop {} {} {} {} {}", h.uid, p.0, p.1, q.0, q.1));
        if self.keydrop.len() > 1 {
            self.keydrop.pop_front().unwrap()
        } else {
            *self.keydrop.front().unwrap()
        }
    }
    fn read_user_pub(&mut self, h: &Human) -> Result<Vec<u8>, approver::PubReadError> {
        self.log.push(format!("read_pub {}", h.uid));
        self.user_pub.clone()
    }
    fn hand_off(
        &mut self,
        bundle: Secret,
        term: Option<&str>,
        sudo_uid: Option<u32>,
        launcher: &[u8],
        draw: bool,
    ) -> &'static str {
        assert_eq!(term, self.want_term);
        self.log.push("hand_off".into());
        self.handed_draw = Some(draw);
        self.screen.extend_from_slice(b"<hand-off>");
        self.handed_uid = Some(sudo_uid);
        self.launcher = Some(launcher.to_vec());
        self.handed = Some(bundle.as_ref().to_vec());
        "handoff_failed"
    }
    fn say(&mut self, line: &str) {
        self.screen
            .extend_from_slice(crate::texts::shown(self.lang, line).as_bytes());
        self.screen.push(b'\n');
        self.said.push(line.into());
    }
    fn say_step(&mut self, line: &str) {
        self.screen
            .extend_from_slice(crate::texts::step_text(self.lang, line, self.columns).as_bytes());
        self.screen.push(b'\n');
        self.said.push(line.into());
    }
    fn set_language(&mut self, lang: &'static str) {
        self.lang = crate::texts::lang_of(lang);
    }
}

/// The front's frames: not dumpable, `AINW` `n` times, then the bundle.
fn renewing_frames(n: usize) -> VecDeque<Result<Frame, ReadError>> {
    let bundle = format!(r#"{{"ai_key":"{KEY}"}}"#).into_bytes();
    let mut v: VecDeque<Result<Frame, ReadError>> =
        [Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec()))].into();
    for _ in 0..n {
        v.push_back(Ok((ctl::AI_AGAIN, Vec::new())));
    }
    v.push_back(Ok((ctl::BUNDLE, bundle)));
    v
}

/// The log from the first AI role's check to the next stop of every
/// child.
fn conversation(h: &Fake) -> Vec<&str> {
    let log: Vec<&str> = h.log.iter().map(String::as_str).collect();
    let from = log.iter().position(|l| *l == "hello ja").unwrap();
    let to = from + log[from..].iter().position(|l| *l == "kill").unwrap();
    log[from..to].to_vec()
}

/// The front asked for a new AI role after the person went back from
/// the page of the changes: the old one is stopped and gone (with the
/// front the only process of the setup user) before the new one is
/// started, the new one is checked as the first was, and only then the
/// front gets its socket. The run then goes on as before, and the
/// bundle is handed over once.
#[test]
fn a_new_ai_role_replaces_the_old_one_only_after_it_is_gone() {
    let mut h = Fake::new();
    h.frames = renewing_frames(2);
    let end = run(&mut h, &os(&["ja"]));
    assert_eq!(end, End::Refused("handoff_failed"));
    let renew = ["stop ai", "new ai socket", "ai", "check ai", "send ai"];
    let mut want = vec!["hello ja", "ai", "check ai", "recv 3600s"];
    for _ in 0..2 {
        want.extend(renew);
        want.push("recv");
    }
    let got: Vec<String> = conversation(&h)
        .iter()
        .map(|l| match l.strip_prefix("recv ") {
            // Later reads wait for what is left of the hour.
            Some(secs) if *l != "recv 3600s" => {
                let n: u64 = secs.trim_end_matches('s').parse().unwrap();
                assert!((3590..=3600).contains(&n), "{l}");
                "recv".to_string()
            }
            _ => l.to_string(),
        })
        .collect();
    assert_eq!(got, want);
    assert!(h.handed.is_some());
}

/// One `AINW` more than the limit: protocol_error, every child
/// stopped, nothing handed over, no new AI role.
#[test]
fn one_new_ai_role_more_than_the_limit_is_a_protocol_error() {
    let mut h = Fake::new();
    h.frames = renewing_frames(crate::AI_RENEW_MAX + 1);
    let end = run(&mut h, &os(&["ja"]));
    assert_eq!(end, End::Refused("protocol_error"));
    assert!(h.handed.is_none());
    let log = conversation(&h);
    assert_eq!(
        log.iter().filter(|l| **l == "send ai").count(),
        crate::AI_RENEW_MAX
    );
    assert_eq!(
        log.iter().filter(|l| **l == "ai").count(),
        crate::AI_RENEW_MAX + 1
    );
    // Every child stopped right after the read.
    let last = h.log.iter().rposition(|l| l.starts_with("recv ")).unwrap();
    assert_eq!(h.log[last + 1], "kill");
    // AINW with a payload is refused by the frame's limit.
    assert_eq!(ctl::limit(ctl::AI_AGAIN), Some(0));
    assert_eq!(ctl::limit(ctl::AI_SOCKET), Some(0));
}

/// When the old AI role does not go, or the new one cannot be started
/// or confirmed not dumpable, nothing is handed over, the front gets no
/// socket, and every child is stopped.
#[test]
fn a_new_ai_role_that_cannot_be_trusted_stops_the_setup() {
    type Setup = fn(&mut Fake);
    let cases: [(Setup, &str, &[&str]); 3] = [
        (
            |h| h.ai_stop = [Err("setup_child_survived")].into(),
            "setup_child_survived",
            &["stop ai"],
        ),
        (
            |h| h.ai_starts = [Ok(()), Err("child_failed")].into(),
            "child_failed",
            &["stop ai", "new ai socket", "ai"],
        ),
        (
            |h| h.ai_checks = [true, false].into(),
            "dumpable_not_confirmed",
            &["stop ai", "new ai socket", "ai", "check ai"],
        ),
    ];
    for (setup, code, tail) in cases {
        let mut h = Fake::new();
        h.frames = renewing_frames(1);
        setup(&mut h);
        let end = run(&mut h, &os(&["ja"]));
        assert_eq!(end, End::Refused(code));
        assert!(h.handed.is_none(), "{code}");
        let log = conversation(&h);
        assert!(log.ends_with(tail), "{code}: {log:?}");
        assert!(!h.log.iter().any(|l| l == "send ai"), "{code}");
        // Every child stopped after it.
        let at = h
            .log
            .iter()
            .rposition(|l| l == tail[tail.len() - 1])
            .unwrap();
        assert_eq!(h.log[at + 1], "kill", "{code}");
    }
}

/// Once the bundle came, the launcher reads the front no more: an
/// `AINW` behind it is never read, no new AI role is started, and the
/// root writer's last check follows with no way back.
#[test]
fn no_new_ai_role_after_the_bundle() {
    let mut h = Fake::new();
    let mut frames = renewing_frames(0);
    frames.push_back(Ok((ctl::AI_AGAIN, Vec::new())));
    h.frames = frames;
    let end = run(&mut h, &os(&["ja"]));
    assert_eq!(end, End::Refused("handoff_failed"));
    assert!(h.handed.is_some());
    assert_eq!(h.frames.len(), 1, "the AINW behind the bundle is not read");
    assert_eq!(h.log.iter().filter(|l| *l == "ai").count(), 1);
    assert!(!h.log.iter().any(|l| l == "stop ai"));
}

/// The real host makes a new AI socket pair only when it holds no end
/// of one, sends it only on a control socket, and stops an AI role
/// only when it has one. Nothing is started here.
#[test]
fn the_real_host_replaces_the_ai_role_only_in_order() {
    let mut h = crate::real::RealHost::new(Paths::production());
    assert_eq!(h.stop_ai(user()), Err("setup_child_survived"));
    assert_eq!(h.new_ai_socket(), Ok(()));
    assert_eq!(h.new_ai_socket(), Err("child_failed"));
    // No control socket: nothing to send it on.
    assert_eq!(h.front_send_ai(), Err("front_failed"));
}

#[test]
fn the_whole_run_in_order() {
    let mut h = Fake::new();
    let end = run(&mut h, &os(&["ja"]));
    // The fake's hand-off "fails" so that run returns.
    assert_eq!(end, End::Refused("handoff_failed"));
    let log: Vec<&str> = h.log.iter().map(String::as_str).collect();
    assert_eq!(
        log,
        [
            "harden",
            "fds",
            "read /etc/passwd",
            "subreaper",
            "lock",
            "ssh_keygen",
            "key_state alice",
            "read /etc/pezate/pezate.toml",
            "read /etc/group",
            "count",
            "save",
            "inspect",
            // Whatever the inspector left is gone before the front starts.
            "kill",
            "sweep",
            "reap",
            "count",
            "front",
            "recv 10s",
            "check front",
            "hello ja",
            "ai",
            "check ai",
            "recv 3600s",
            "kill",
            "sweep",
            "reap",
            "count",
            // The screen is cleared for the key step, which starts on a
            // clean screen under its heading.
            "restore",
            // The approval key, only now, as alice.
            "key_state alice",
            // Typed-ahead input dropped, then the pause before ssh-keygen.
            "flush",
            "ready",
            "key_child 1000 Create",
            "restore keep",
            // The new pair checked with -y, as an existing one is.
            "key_child 1000 Check",
            "restore keep",
            "read_pub 1000",
            // The root screen starts: the screen is cleared.
            "restore",
            "hand_off",
        ]
    );
}

#[test]
fn the_key_reaches_only_the_hand_off_pipe() {
    let mut h = Fake::new();
    run(&mut h, &os(&["en"]));
    let handed = String::from_utf8(h.handed.clone().unwrap()).unwrap();
    assert!(handed.contains(KEY));
    // Not in anything said, nor in any path or step the launcher took
    // (the Host has no way to write a file: only the lock and the pipe).
    assert!(h.said.iter().all(|l| !l.contains("sk-test")));
    assert!(h.log.iter().all(|l| !l.contains("sk-test")));
}

#[test]
fn argv_and_environment_refusals_start_nothing() {
    for (argv, code) in [
        (&[][..], "usage"),
        (&["en", "x"][..], "usage"),
        (&["xx"][..], "usage"),
    ] {
        let mut h = Fake::new();
        assert_eq!(run(&mut h, &os(argv)), End::Refused(code));
        assert_eq!(h.log, ["harden", "fds"]);
    }
    let mut h = Fake::new();
    h.ids = (1000, 0);
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("not_root"));
    let mut h = Fake::new();
    h.ids = (0, 1000);
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("not_root"));
    let mut h = Fake::new();
    h.terminals = false;
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("not_a_terminal"));
    assert!(!h.children());
    let mut h = Fake::new();
    h.env.insert("SUDO_USER", "mallory");
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("sudo_env_mismatch"));
    assert!(!h.children() && !h.started("lock"));
    let mut h = Fake::new();
    h.env.remove("SUDO_GID");
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("sudo_env_mismatch"));
    // Root's own shell: no SUDO_* at all is accepted.
    let mut h = Fake::new();
    for k in ["SUDO_UID", "SUDO_GID", "SUDO_USER"] {
        h.env.remove(k);
    }
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    let mut h = Fake::new();
    h.lock = Err("setup_busy");
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("setup_busy"));
    assert!(!h.children());
}

/// The uid sudo named, once checked, reaches the writer for its record;
/// root's own shell and `SUDO_UID=0` pass none.
#[test]
fn the_checked_sudo_uid_is_handed_off() {
    let mut h = Fake::new();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(h.handed_uid, Some(Some(1000)));
    let mut h = Fake::new();
    for k in ["SUDO_UID", "SUDO_GID", "SUDO_USER"] {
        h.env.remove(k);
    }
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(h.handed_uid, Some(None));
    let mut h = Fake::new();
    h.env.insert("SUDO_UID", "0");
    h.env.insert("SUDO_GID", "0");
    h.env.insert("SUDO_USER", "root");
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(h.handed_uid, Some(None));
}

/// The writer's whole environment: nothing but these names.
#[test]
fn the_hand_off_environment_is_fixed() {
    use crate::real::hand_off_env;
    let names = |e: &[(&'static str, String)]| e.iter().map(|(k, _)| *k).collect::<Vec<_>>();
    let e = hand_off_env("7", Some("xterm"), Some(1000), None);
    assert_eq!(names(&e), ["PATH", crate::LOCK_FD_ENV, "TERM", "SUDO_UID"]);
    assert!(e.contains(&("SUDO_UID", "1000".to_string())));
    assert!(e.contains(&(crate::LOCK_FD_ENV, "7".to_string())));
    let e = hand_off_env("7", None, None, None);
    assert_eq!(names(&e), ["PATH", crate::LOCK_FD_ENV]);
    // With the role's socket: the size read before the role started.
    let e = hand_off_env("7", None, None, Some((80, 24)));
    assert_eq!(
        names(&e),
        ["PATH", crate::LOCK_FD_ENV, crate::DRAW_SIZE_ENV]
    );
    assert!(e.contains(&(crate::DRAW_SIZE_ENV, "80x24".to_string())));
    assert_eq!(crate::DRAW_SIZE_ENV, "PEZATE_SETUP_DRAW_SIZE");
}

#[test]
fn a_bad_term_is_dropped_not_passed() {
    let mut h = Fake::new();
    h.env.insert("TERM", "xterm\u{1b}]0;x");
    h.want_term = None;
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert!(h.started("front") && h.started("hand_off"));
}

#[test]
fn already_configured_prints_the_line_and_starts_nothing() {
    let mut h = Fake::new();
    h.marker = true;
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::AlreadyDone);
    assert_eq!(end.exit_code(), 24);
    assert_eq!(h.said, [ALREADY_DONE_LINE]);
    assert!(!h.children());
    assert!(!h.started("hand_off"));
}

#[test]
fn a_bad_or_busy_setup_user_starts_nothing() {
    let mut h = Fake::new();
    h.files.insert(
        h.paths.passwd.clone(),
        Ok(Some(
            PASSWD.replace("/usr/sbin/nologin", "/bin/sh").into_bytes(),
        )),
    );
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("setup_user_invalid")
    );
    assert!(!h.children());

    let mut h = Fake::new();
    h.left = [1].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("setup_user_running")
    );
    assert!(!h.children());

    let mut h = Fake::new();
    h.files.insert(h.paths.group.clone(), Ok(None));
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("accounts_unreadable")
    );
    assert!(!h.children());
}

#[test]
fn the_ai_role_waits_for_the_front_to_be_not_dumpable() {
    // No report in time.
    let mut h = Fake::new();
    h.frames = [Err(ReadError::Timeout)].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("dumpable_not_confirmed")
    );
    assert!(h.started("front") && !h.started("ai") && !h.started("hand_off"));
    // The front closed before reporting.
    let mut h = Fake::new();
    h.frames = [Err(ReadError::Closed)].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("dumpable_not_confirmed")
    );
    assert!(!h.started("ai"));
    // Something else first.
    let mut h = Fake::new();
    h.frames = [Ok((ctl::BUNDLE, b"{}".to_vec()))].into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("protocol_error"));
    assert!(!h.started("ai"));
    // The right tag with a wrong payload.
    let mut h = Fake::new();
    h.frames = [Ok((ctl::DUMPABLE, b"pezate-setup-ctl/2".to_vec()))].into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("protocol_error"));
    assert!(!h.started("ai"));
    // The report came, /proc disagrees.
    let mut h = Fake::new();
    h.front_ok = false;
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("dumpable_not_confirmed")
    );
    assert!(!h.started("ai") && !h.started("hello en"));
    // The AI role itself does not become not dumpable.
    let mut h = Fake::new();
    h.ai_ok = false;
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("dumpable_not_confirmed")
    );
    assert!(!h.started("hand_off"));
    // Every failure stops all children and gives the terminal back.
    assert_eq!(h.log[h.log.len() - 5], "kill");
    assert_eq!(h.log.last().unwrap(), "restore");
}

#[test]
fn a_stop_sent_before_the_ai_check_fails_ends_with_its_reason() {
    // The front refuses the facts, sends STOP and exits; the AI role then
    // fails its check. The run ends with the front's reason.
    let stop = || -> VecDeque<Result<Frame, ReadError>> {
        [
            Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
            Ok((ctl::STOP, b"facts_invalid".to_vec())),
        ]
        .into()
    };
    let mut h = Fake::new();
    h.frames = stop();
    h.ai_ok = false;
    let end = run(&mut h, &os(&["en"]));
    // The root's own code stays in the record beside the front's reason.
    assert_eq!(
        end,
        End::StoppedAfterRefusal("facts_invalid".into(), "dumpable_not_confirmed")
    );
    assert_eq!(end.exit_code(), 29);
    assert!(!h.started("hand_off") && h.handed.is_none());
    assert_eq!(h.said, [crate::MANUAL_LINE]);
    // The AI role was checked first, then the stop read only briefly.
    let at = h.log.iter().position(|l| l == "check ai").unwrap();
    assert_eq!(h.log[at + 1], "recv 1s");
    assert_eq!(h.log[h.log.len() - 5], "kill");
    assert_eq!(h.log.last().unwrap(), "restore");
    // The same when the AI role cannot be started.
    let mut h = Fake::new();
    h.frames = stop();
    h.ai_start = Err("child_failed");
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(
        end,
        End::StoppedAfterRefusal("facts_invalid".into(), "child_failed")
    );
    assert_eq!(end.exit_code(), 29);
    assert!(!h.started("check ai") && !h.started("hand_off"));
    // No stop: the refusal stays.
    let mut h = Fake::new();
    h.frames = [Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec()))].into();
    h.ai_ok = false;
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("dumpable_not_confirmed")
    );
    let mut h = Fake::new();
    h.frames = [Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec()))].into();
    h.ai_start = Err("child_failed");
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("child_failed"));
    // A bundle is never taken before the AI role is confirmed.
    let mut h = Fake::new();
    h.ai_ok = false;
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("dumpable_not_confirmed")
    );
    assert!(h.handed.is_none());
    // A stop with a reason outside the code rule does not count.
    let mut h = Fake::new();
    h.frames = [
        Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
        Ok((ctl::STOP, b"Bad Reason".to_vec())),
    ]
    .into();
    h.ai_ok = false;
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("dumpable_not_confirmed")
    );
}

#[test]
fn a_process_left_before_the_root_screen_means_nothing_is_written() {
    let mut h = Fake::new();
    // 0 before any child, 0 after the inspector, then three rounds with
    // one process left at the end.
    h.left = [0, 0, 1, 1, 1].into();
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("setup_child_survived"));
    assert_eq!(end.exit_code(), 30);
    assert!(!h.started("hand_off"));
    assert!(h.handed.is_none());
    assert_eq!(h.log.last().unwrap(), "restore");
    // A process left after the inspector: the front never starts.
    let mut h = Fake::new();
    h.left = [0, 1, 1, 1].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("setup_child_survived")
    );
    assert!(!h.started("front"));
}

// ------------------------------------------------- the draw-only role

/// The steps of the draw-only role's start, right before the hand-off
/// (after the key step): counted once more, started, checked, given the
/// terminal, counted again once ready. It is not stopped: its socket
/// goes across the hand-off.
const DRAW_STEPS: &[&str] = &[
    // Counted once more right before the start.
    "count",
    "draw",
    "draw spoke",
    "draw recv 10s",
    "check draw",
    "draw hello ja",
    "draw recv 10s",
    // Counted again once it is ready: it must be alone, and still not
    // dumpable.
    "draw alone",
    "check draw",
    "hand_off",
];

/// The stop sequence, with the terminal put back.
const STOP_STEPS: &[&str] = &["kill", "sweep", "reap", "count", "restore"];

fn steps_from_the_bundle(h: &Fake) -> Vec<&str> {
    let from = h.log.iter().position(|l| l == "recv 3600s").unwrap();
    h.log[from..].iter().map(String::as_str).collect()
}

#[test]
fn the_draw_role_starts_only_after_everything_else_was_stopped() {
    let mut h = Fake::new();
    h.draw_wanted = true;
    let end = run(&mut h, &os(&["ja"]));
    assert_eq!(end, End::Refused("handoff_failed"));
    let steps = steps_from_the_bundle(&h);
    let mut plain = Fake::new();
    run(&mut plain, &os(&["ja"]));
    let plain_steps = steps_from_the_bundle(&plain);
    // The run without the role up to the hand-off: every part that
    // talked to the AI stopped and counted, the terminal put back, the
    // key step (ssh-keygen with no role alive), the terminal put back.
    let hand = plain_steps.iter().position(|l| *l == "hand_off").unwrap();
    assert_eq!(steps[..hand], plain_steps[..hand]);
    assert!(steps[..hand].contains(&"key_state alice"));
    assert_eq!(&steps[hand..hand + DRAW_STEPS.len()], DRAW_STEPS);
    // The fake hand-off returns: the role is stopped, the terminal put
    // back.
    assert_eq!(&steps[hand + DRAW_STEPS.len()..], STOP_STEPS);
    assert_eq!(h.handed_draw, Some(true));
    assert_eq!(plain.handed_draw, Some(false));
    assert_eq!(h.handed, plain.handed);
    assert_eq!(h.launcher, plain.launcher);
    // Nothing of the role is said to the person.
    assert_eq!(h.said, plain.said);
}

#[test]
fn the_hand_off_arguments_name_the_role_s_socket() {
    assert_eq!(real::hand_off_args(None), ["--from-setup"]);
    assert_eq!(
        real::hand_off_args(Some(11)),
        ["--from-setup", "--draw-fd", "11"]
    );
}

#[test]
fn the_draw_role_is_not_started_where_the_pages_cannot_be_shown() {
    // The fake's default; the whole run's order is in
    // the_whole_run_in_order.
    let mut h = Fake::new();
    run(&mut h, &os(&["en"]));
    assert!(h
        .log
        .iter()
        .all(|l| !l.starts_with("draw") && l != "check draw"));
    assert!(h.handed.is_some());

    // TERM unset or dumb, a small or unknown screen, no program.
    let big = Some((120, 40));
    assert!(draw::wanted(Some("xterm-256color"), big, true));
    assert!(draw::wanted(Some("linux"), Some((80, 24)), true));
    assert!(!draw::wanted(None, big, true));
    assert!(!draw::wanted(Some("dumb"), big, true));
    assert!(!draw::wanted(Some(""), big, true));
    assert!(!draw::wanted(Some("xterm\x1b[2J"), big, true));
    assert!(!draw::wanted(Some("xterm"), Some((79, 24)), true));
    assert!(!draw::wanted(Some("xterm"), Some((80, 23)), true));
    assert!(!draw::wanted(Some("xterm"), Some((0, 0)), true));
    assert!(!draw::wanted(Some("xterm"), None, true));
    assert!(!draw::wanted(Some("xterm"), big, false));
}

#[test]
fn a_setup_process_left_before_the_draw_role_means_nothing_is_written() {
    // 0 before any child, 0 after the inspector, 0 after the front; then
    // the count right before the start finds one (or /proc cannot be
    // read).
    for left in [1, 7, usize::MAX] {
        let mut h = Fake::new();
        h.draw_wanted = true;
        h.left = [0, 0, 0, left].into();
        let end = run(&mut h, &os(&["en"]));
        assert_eq!(end, End::Refused("setup_child_survived"));
        assert_eq!(end.exit_code(), 30);
        assert!(!h.started("draw"), "the role was started");
        assert!(!h.started("hand_off"));
        assert!(h.handed.is_none());
        assert_eq!(h.log.last().unwrap(), "restore");
    }
}

#[test]
fn a_draw_role_that_cannot_be_started_falls_back_to_line_form() {
    type Break = fn(&mut Fake);
    let cases: &[(&str, Break)] = &[
        ("no start", |h| h.draw_start = Err(())),
        ("nothing said", |h| h.draw_frames.clear()),
        ("timeout", |h| {
            h.draw_frames = [Err(ReadError::Timeout)].into()
        }),
        ("another protocol", |h| {
            h.draw_frames = [Ok((draw::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec()))].into();
        }),
        ("another frame first", |h| {
            h.draw_frames = [Ok((draw::READY, Vec::new()))].into();
        }),
        ("/proc disagrees", |h| h.draw_ok = false),
        ("hello not sent", |h| h.draw_hello = Err(())),
        ("gone after hello", |h| {
            h.draw_frames.pop_back();
        }),
        ("cannot draw", |h| {
            h.draw_frames.pop_back();
            h.draw_frames
                .push_back(Ok((draw::STOP, b"no_full_screen".to_vec())));
        }),
        ("ready with a payload", |h| {
            h.draw_frames.pop_back();
            h.draw_frames.push_back(Ok((draw::READY, b"x".to_vec())));
        }),
        ("a frame of the front", |h| {
            h.draw_frames.pop_back();
            h.draw_frames.push_back(Ok((ctl::BUNDLE, b"{}".to_vec())));
        }),
        ("not alone once ready", |h| h.draw_alone = false),
    ];
    let mut plain = Fake::new();
    run(&mut plain, &os(&["en"]));
    for (name, breaks) in cases {
        let mut h = Fake::new();
        h.draw_wanted = true;
        breaks(&mut h);
        let end = run(&mut h, &os(&["en"]));
        // The setup went on to the hand-off, in line form.
        assert_eq!(end, End::Refused("handoff_failed"), "{name}");
        assert_eq!(h.handed, plain.handed, "{name}");
        assert_eq!(h.launcher, plain.launcher, "{name}");
        // One fixed line says so, after the key step, before the root
        // screen.
        let mut said = plain.said.clone();
        said.extend([draw::FALLBACK_LINE.to_string(), String::new()]);
        assert_eq!(h.said, said, "{name}");
        assert_eq!(h.keys, plain.keys, "{name}");
        assert_eq!(h.handed_draw, Some(false), "{name}");
        // Whatever was started was stopped and counted, and the terminal
        // put back, before the hand-off: the last step of the role, then
        // the stop sequence, then the hand-off.
        let steps = steps_from_the_bundle(&h);
        let last = steps
            .iter()
            .rposition(|l| l.starts_with("draw") || *l == "check draw")
            .unwrap();
        let mut want = STOP_STEPS.to_vec();
        want.push("hand_off");
        assert_eq!(steps[last + 1..], want, "{name}");
        // The terminal is sent only after /proc agreed.
        let hello = steps.iter().position(|l| l.starts_with("draw hello"));
        let check = steps.iter().position(|l| *l == "check draw");
        if let Some(hello) = hello {
            assert!(h.draw_ok && check.is_some_and(|c| c < hello), "{name}");
        }
    }
}

#[test]
fn a_slow_draw_role_gets_one_line_while_the_terminal_is_root_s() {
    // A role that works says nothing to the person.
    let mut h = Fake::new();
    h.draw_wanted = true;
    run(&mut h, &os(&["en"]));
    assert!(!h.said.iter().any(|l| l == draw::OPENING_LINE));
    assert!(!h.said.iter().any(|l| l == draw::FALLBACK_LINE));

    // Silent for the first wait, then it starts: the one line, said
    // after the start and before the first frame is read, that is
    // before the terminal is sent; the rest of the wait is what is left
    // of DUMPABLE_TIMEOUT. No fallback line.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.draw_slow = true;
    run(&mut h, &os(&["en"]));
    assert_eq!(
        h.said.iter().filter(|l| *l == draw::OPENING_LINE).count(),
        1
    );
    assert!(!h.said.iter().any(|l| l == draw::FALLBACK_LINE));
    let steps = steps_from_the_bundle(&h);
    let spoke = steps.iter().position(|l| *l == "draw spoke").unwrap();
    assert_eq!(steps[spoke + 1], "draw recv 9s");
    assert!(steps[..spoke].iter().all(|l| !l.starts_with("draw hello")));
    assert_eq!(
        crate::DRAW_NOTICE_AFTER + Duration::from_secs(9),
        crate::DUMPABLE_TIMEOUT
    );
    // The number in the line is that timeout.
    assert!(draw::OPENING_LINE.contains(&format!(
        "up to {} seconds",
        crate::DUMPABLE_TIMEOUT.as_secs()
    )));

    // Silent to the end: after the key step, the first line while it
    // waits, then, with the terminal put back, the second. The screen
    // has them in that order, each on its own line.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.draw_slow = true;
    h.draw_frames = [Err(ReadError::Timeout)].into();
    run(&mut h, &os(&["en"]));
    let opening = h.said.iter().position(|l| l == draw::OPENING_LINE);
    let fallback = h.said.iter().position(|l| l == draw::FALLBACK_LINE);
    let heading = h
        .said
        .iter()
        .position(|l| *l == approver::key_step_heading());
    assert!(heading < opening && opening < fallback, "{:?}", h.said);
    assert!(opening.is_some() && heading.is_some());
    assert_eq!(h.said[fallback.unwrap() + 1], "");
    // Nothing was said between the hand-over of the terminal and its
    // return: no hello was sent here at all.
    assert!(!h.log.iter().any(|l| l.starts_with("draw hello")));

    // In Japanese, as the tables have them.
    let ja = pezate_i18n::Lang::Ja;
    assert_ne!(
        crate::texts::shown(ja, draw::OPENING_LINE),
        draw::OPENING_LINE
    );
    assert_ne!(
        crate::texts::shown(ja, draw::FALLBACK_LINE),
        draw::FALLBACK_LINE
    );
    assert!(crate::texts::shown(ja, draw::OPENING_LINE).contains("10"));
}

#[test]
fn nothing_is_said_while_the_draw_role_holds_the_terminal() {
    // The role took the terminal and then says nothing: the launcher
    // waits for READY without a word, and says the fallback line only
    // after the stop put the terminal back.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.draw_frames.pop_back();
    h.draw_frames.push_back(Err(ReadError::Timeout));
    let mut plain = Fake::new();
    run(&mut plain, &os(&["en"]));
    run(&mut h, &os(&["en"]));
    assert!(!h.said.iter().any(|l| l == draw::OPENING_LINE));
    // The key step's lines, then the fallback line.
    assert_eq!(h.said[..plain.said.len()], plain.said[..]);
    assert_eq!(h.said[plain.said.len()], draw::FALLBACK_LINE);
    let hello = h.log.iter().position(|l| l.starts_with("draw hello"));
    let restore = h.log.iter().rposition(|l| l == "restore");
    assert!(hello.is_some() && hello < restore);
}

#[test]
fn the_real_wait_for_the_role_reads_nothing() {
    use std::io::Write as _;
    use std::os::unix::net::UnixStream;
    let (a, mut b) = UnixStream::pair().unwrap();
    let a: std::os::fd::OwnedFd = a.into();
    use std::os::fd::AsFd as _;
    assert!(!real::readable_within(a.as_fd(), Duration::from_millis(50)));
    b.write_all(b"DMPS").unwrap();
    assert!(real::readable_within(a.as_fd(), Duration::from_secs(5)));
    // Still there to be read as a frame.
    let mut got = [0u8; 4];
    assert_eq!(rustix::io::read(&a, &mut got), Ok(4));
    assert_eq!(&got, b"DMPS");
    // The end of the stream counts as spoken.
    drop(b);
    assert!(real::readable_within(a.as_fd(), Duration::from_secs(5)));
    // No role: the read that follows says so.
    let mut h = real::RealHost::new(Paths::production());
    assert!(Host::draw_spoke(&mut h, Duration::from_secs(60)));
}

#[test]
fn the_draw_role_is_counted_again_once_it_is_ready() {
    // Ready, alone and still not dumpable: only then is it taken.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.want_term = Some("xterm");
    assert_eq!(
        draw::start(&mut h, user(), "en", Some("xterm")),
        Ok(draw::Started::Ready)
    );
    let ready = h.log.iter().rposition(|l| l == "draw recv 10s").unwrap();
    assert_eq!(h.log[ready + 1..], ["draw alone", "check draw"]);

    // Another process of the uid is there after READY (the fake counts 0
    // before the start): everything of the uid is stopped and counted,
    // the terminal is put back, and the answer is line form.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.want_term = Some("xterm");
    h.draw_alone = false;
    assert_ne!(
        draw::start(&mut h, user(), "en", Some("xterm")),
        Ok(draw::Started::Ready)
    );
    let alone = h.log.iter().rposition(|l| l == "draw alone").unwrap();
    assert_eq!(
        h.log[alone + 1..],
        ["kill", "sweep", "reap", "count", "restore"]
    );

    // Traced or dumpable again at the second look.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.want_term = Some("xterm");
    h.draw_ok_second = false;
    assert_ne!(
        draw::start(&mut h, user(), "en", Some("xterm")),
        Ok(draw::Started::Ready)
    );
    assert_eq!(h.log.last().unwrap(), "restore");

    // It stays alone and cannot be stopped: nothing is written.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.draw_alone = false;
    h.left = [0, 0, 0, 0, 1, 1, 1].into();
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("setup_child_survived"));
    assert!(h.handed.is_none());
}

#[test]
fn the_real_count_takes_only_the_role_alone() {
    // The rule of the real host on a fake /proc: exactly the role's pid.
    let alone = fake_proc(&[(50, &status([991; 4])), (51, &status([0; 4]))]);
    assert_eq!(procs::uid_pids(&alone, 991, None).unwrap(), [50]);
    let two = fake_proc(&[
        (50, &status([991; 4])),
        (52, &status([1000, 991, 1000, 1000])),
    ]);
    assert_eq!(procs::uid_pids(&two, 991, None).unwrap(), [50, 52]);
    let mut h = real::RealHost::new(Paths {
        proc: alone.to_str().unwrap().to_string(),
        ..Paths::production()
    });
    // No role was started by this host: never alone.
    assert!(!Host::draw_alone(&mut h, user()));
    std::fs::remove_dir_all(alone).unwrap();
    std::fs::remove_dir_all(two).unwrap();
}

#[test]
fn a_draw_role_that_cannot_be_stopped_means_nothing_is_written() {
    // Started and ready, then one process left in each of the three
    // rounds of the stop.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.left = [0, 0, 0, 0, 1, 1, 1].into();
    let end = run(&mut h, &os(&["en"]));
    // Kept for the hand-off, which returned (the fake's exec fails):
    // stopped then, and it stays.
    assert_eq!(end, End::Refused("setup_child_survived"));
    assert!(h.started("draw") && h.started("hand_off"));
    assert_eq!(h.handed_draw, Some(true));
    // The terminal was still put back for the last lines.
    assert_eq!(h.log.last().unwrap(), "restore");

    // The same when it could not be started and cannot be stopped.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.draw_ok = false;
    h.left = [0, 0, 0, 0, 1, 1, 1].into();
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("setup_child_survived"));
    assert!(h.handed.is_none());

    // /proc cannot be read after the stop (after the returned hand-off).
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.left = [0, 0, 0, 0, usize::MAX, usize::MAX, usize::MAX].into();
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("setup_child_survived"));
    assert_eq!(h.handed_draw, Some(true));
    assert_eq!(h.log.last().unwrap(), "restore");
}

#[test]
fn a_terminal_not_put_back_after_the_draw_role_means_nothing_is_written() {
    // Straight on the functions: the role is ready, the stop succeeds,
    // the terminal cannot be put back.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.want_term = Some("xterm");
    assert_eq!(
        draw::start(&mut h, user(), "en", Some("xterm")),
        Ok(draw::Started::Ready)
    );
    h.restore_ok = false;
    assert_eq!(draw::stop(&mut h, user()), Err("terminal_unwritable"));
    // A process left counts before the terminal.
    h.left = [1, 1, 1].into();
    assert_eq!(draw::stop(&mut h, user()), Err("setup_child_survived"));
    assert_eq!(h.log.last().unwrap(), "restore", "still tried");

    // Not started, and the terminal cannot be put back after its stop.
    let mut h = Fake::new();
    h.draw_wanted = true;
    h.want_term = Some("xterm");
    h.draw_ok = false;
    h.restore_ok = false;
    assert_eq!(
        draw::start(&mut h, user(), "en", Some("xterm")),
        Err("terminal_unwritable")
    );
}

#[test]
fn the_draw_role_gets_one_descriptor_and_its_own_protocol() {
    // The launcher's HELO for the role: the role's protocol word, one
    // descriptor.
    let (launcher, role) = rustix::net::socketpair(
        rustix::net::AddressFamily::UNIX,
        rustix::net::SocketType::STREAM,
        rustix::net::SocketFlags::CLOEXEC,
        None,
    )
    .unwrap();
    let tty: std::os::fd::OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    real::send_draw_hello(&launcher, "ko", &tty).unwrap();
    let mut buf = [0u8; 128];
    let mut space = [0u8; rustix::cmsg_space!(ScmRights(4))];
    let mut control = rustix::net::RecvAncillaryBuffer::new(&mut space);
    let got = rustix::net::recvmsg(
        &role,
        &mut [std::io::IoSliceMut::new(&mut buf)],
        &mut control,
        rustix::net::RecvFlags::CMSG_CLOEXEC,
    )
    .unwrap();
    let mut fds = Vec::new();
    for m in control.drain() {
        if let rustix::net::RecvAncillaryMessage::ScmRights(it) = m {
            fds.extend(it);
        }
    }
    assert_eq!(fds.len(), 1, "exactly the terminal");
    let a = rustix::fs::fstat(&fds[0]).unwrap();
    let b = rustix::fs::fstat(&tty).unwrap();
    assert_eq!((a.st_dev, a.st_ino), (b.st_dev, b.st_ino));
    let payload = b"pezate-setup-draw/1 lang=ko";
    let mut want = b"HELO".to_vec();
    want.extend((payload.len() as u32).to_be_bytes());
    want.extend(payload);
    assert_eq!(&buf[..got.bytes], want);
    assert_eq!(draw::hello_payload("ko").as_bytes(), payload);
    assert!(payload.len() <= draw::limit(draw::HELLO).unwrap());

    // The two protocols cannot be taken for each other.
    assert_ne!(draw::PROTOCOL, ctl::PROTOCOL);
    assert_eq!(draw::limit(draw::DUMPABLE), Some(draw::PROTOCOL.len()));
    // The frames of the front's socket are not frames of this one.
    for tag in [ctl::BUNDLE, ctl::FACTS, ctl::CONFIG, ctl::NO_CONFIG] {
        assert_eq!(draw::limit(tag), None);
    }
}

#[test]
fn the_draw_socket_reads_only_its_own_small_frames() {
    let frame = |tag: [u8; 4], p: &[u8]| {
        let mut v = tag.to_vec();
        v.extend((p.len() as u32).to_be_bytes());
        v.extend(p);
        v
    };
    let ok = frame(draw::DUMPABLE, draw::PROTOCOL.as_bytes());
    assert_eq!(
        draw::read_frame(&mut ok.as_slice(), &[draw::DUMPABLE]),
        Ok((draw::DUMPABLE, draw::PROTOCOL.as_bytes().to_vec()))
    );
    // Not allowed now.
    assert_eq!(
        draw::read_frame(&mut ok.as_slice(), &[draw::READY, draw::STOP]),
        Err(ReadError::Protocol)
    );
    // Over the tag's limit: refused from the header, the payload is not
    // read (nor is room made for it).
    let mut big = draw::READY.to_vec();
    big.extend(u32::MAX.to_be_bytes());
    assert_eq!(
        draw::read_frame(&mut big.as_slice(), &[draw::READY]),
        Err(ReadError::Protocol)
    );
    let long = frame(draw::STOP, &[b'a'; 65]);
    assert_eq!(
        draw::read_frame(&mut long.as_slice(), &[draw::STOP]),
        Err(ReadError::Protocol)
    );
    // A tag of the front's socket, even when asked for.
    let bundle = frame(ctl::BUNDLE, b"{}");
    assert_eq!(
        draw::read_frame(&mut bundle.as_slice(), &[ctl::BUNDLE]),
        Err(ReadError::Protocol)
    );
    // Cut short.
    assert_eq!(
        draw::read_frame(&mut &ok[..10], &[draw::DUMPABLE]),
        Err(ReadError::Closed)
    );
    assert_eq!(
        draw::read_frame(&mut &b""[..], &[draw::DUMPABLE]),
        Err(ReadError::Closed)
    );
}

#[test]
fn the_draw_role_is_started_only_when_the_launcher_holds_nothing() {
    let none: Option<std::os::fd::OwnedFd> = None;
    let held: Option<std::os::fd::OwnedFd> = Some(std::fs::File::open("/dev/null").unwrap().into());
    assert!(real::nothing_held(&[&none, &none, &none, &none], &[]));
    assert!(real::nothing_held(&[], &[]));
    // A socket of the front or of the AI role still open.
    assert!(!real::nothing_held(&[&none, &held, &none, &none], &[]));
    assert!(!real::nothing_held(&[&held, &none, &none, &none], &[]));
    assert!(!real::nothing_held(&[&none, &none, &none, &held], &[]));
    // A child not waited for.
    assert!(!real::nothing_held(&[&none, &none, &none, &none], &[4242]));
}

#[test]
fn the_real_host_without_a_draw_role_answers_no() {
    // No root is needed: the helper is not there, so nothing starts.
    // (A start that succeeds needs root and the installed helper: the
    // scenario tests in a VM cover it.)
    let mut h = real::RealHost::new(Paths {
        lower: "/nonexistent/pezate-setup-lower".into(),
        ..Paths::production()
    });
    assert_eq!(Host::start_draw(&mut h, user(), Some("xterm")), Err(()));
    assert!(Host::draw_recv(&mut h, &[draw::DUMPABLE], Duration::from_millis(10)).is_err());
    assert!(!Host::draw_not_dumpable(&mut h, user()));
    assert_eq!(Host::draw_hello(&mut h, "en"), Err(()));
}

#[test]
fn the_helper_starts_the_draw_role_like_the_front() {
    let mut c = FakeCreds::new();
    let st = lower::main(&mut c, &os(&["draw"]), Some("xterm"));
    assert_eq!(st, lower::status::EXEC_FAILED, "the fake exec returns");
    let mut want: Vec<String> = STEPS.iter().map(|s| s.to_string()).collect();
    want.push(format!(
        "exec /usr/libexec/pezate/pezate-setup-draw PATH={} TERM=xterm",
        crate::CHILD_PATH
    ));
    assert_eq!(c.log, want);
    // No argument, as every part.
    let mut c = FakeCreds::new();
    assert_eq!(
        lower::main(&mut c, &os(&["draw", "x"]), None),
        lower::status::USAGE
    );
    assert!(c.log.is_empty());
    // A descriptor that would survive the exec refuses, as for every
    // part: the role inherits none.
    let mut c = FakeCreds::new();
    c.fds = vec![5];
    assert_eq!(
        lower::main(&mut c, &os(&["draw"]), Some("xterm")),
        lower::status::REFUSED
    );
    assert!(c.log.iter().all(|l| !l.starts_with("exec")));
    // It is a role of pezate-setup, not of the person.
    assert!(!Role::Draw.as_person() && !Role::Draw.quiet());
    assert_eq!(
        Role::Draw.program(&Paths::production()),
        Some("/usr/libexec/pezate/pezate-setup-draw")
    );
    assert_eq!(Role::parse("draw"), Some(Role::Draw));
}

#[test]
fn a_stop_from_the_front_writes_nothing() {
    let mut h = Fake::new();
    h.frames = [
        Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
        Ok((ctl::STOP, b"no_key".to_vec())),
    ]
    .into();
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Stopped("no_key".into()));
    assert_eq!(end.exit_code(), 29);
    assert!(!h.started("hand_off"));
    assert_eq!(h.said, [crate::MANUAL_LINE]);
    // A reason outside the code rule is a protocol error.
    let mut h = Fake::new();
    h.frames = [
        Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
        Ok((ctl::STOP, b"\x1b[31mred".to_vec())),
    ]
    .into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("protocol_error"));
    // The front died, or took too long.
    for (e, code) in [
        (ReadError::Closed, "front_failed"),
        (ReadError::Timeout, "front_timeout"),
    ] {
        let mut h = Fake::new();
        h.frames = [
            Ok((ctl::DUMPABLE, ctl::PROTOCOL.as_bytes().to_vec())),
            Err(e),
        ]
        .into();
        assert_eq!(run(&mut h, &os(&["en"])), End::Refused(code));
        assert!(!h.started("hand_off"));
    }
}

#[test]
fn exit_codes_do_not_overlap_config_apply_or_the_entry_point() {
    for (code, n) in crate::CODES {
        assert!((20..=31).contains(n) || [36, 37].contains(n), "{code}");
    }
    assert_eq!(crate::exit_code("usage"), 20);
    assert_eq!(crate::exit_code("setup_already_done"), 24);
    assert_eq!(crate::exit_code("setup_child_survived"), 30);
}

// ------------------------------------------------------------ the helper

struct FakeCreds {
    paths: Paths,
    log: Vec<String>,
    ids: Ids,
    regain: bool,
    fail: Option<&'static str>,
    fds: Vec<i32>,
    parent: (u32, u32),
    threads: usize,
    calls: u32,
    parent_uids: [u32; 4],
    /// What `drop_key` answers.
    drop: approver::KeyDrop,
}

impl FakeCreds {
    fn new() -> FakeCreds {
        FakeCreds {
            paths: Paths::production(),
            log: Vec::new(),
            ids: Ids {
                uids: [991; 4],
                gids: [991; 4],
                groups: 0,
                caps: [0; 3],
            },
            regain: false,
            fail: None,
            fds: Vec::new(),
            parent: (4242, 4242),
            threads: 1,
            calls: 0,
            parent_uids: [0; 4],
            drop: approver::KeyDrop::Done,
        }
    }
    fn step(&mut self, s: &'static str) -> Result<(), ()> {
        self.log.push(s.into());
        if self.fail == Some(s) {
            Err(())
        } else {
            Ok(())
        }
    }
}

impl Creds for FakeCreds {
    fn paths(&self) -> &Paths {
        &self.paths
    }
    fn threads(&mut self) -> Result<usize, ()> {
        Ok(self.threads)
    }
    fn ppid(&self) -> u32 {
        // The first call is before the steps, the second after.
        if self.log.is_empty() {
            self.parent.0
        } else {
            self.parent.1
        }
    }
    fn read_root_file(&mut self, path: &str, _: usize) -> Result<Option<Vec<u8>>, ()> {
        self.calls += 1;
        Ok(Some(
            if path == "/etc/passwd" { PASSWD } else { GROUP }
                .as_bytes()
                .to_vec(),
        ))
    }
    fn uids_of(&mut self, pid: u32) -> Result<[u32; 4], ()> {
        assert_eq!(pid, self.parent.1);
        self.step("parent")?;
        Ok(self.parent_uids)
    }
    fn ids(&mut self) -> Result<Ids, ()> {
        self.step("ids")?;
        Ok(self.ids)
    }
    fn can_regain_root(&mut self) -> bool {
        self.log.push("regain".into());
        self.regain
    }
    fn setsid(&mut self) -> Result<(), ()> {
        self.step("setsid")
    }
    fn no_new_privs(&mut self) -> Result<(), ()> {
        self.step("nnp")
    }
    fn limit_nproc(&mut self, n: u64) -> Result<(), ()> {
        assert_eq!(n, crate::CHILD_NPROC);
        self.step("nproc")
    }
    fn no_core(&mut self) -> Result<(), ()> {
        self.step("core")
    }
    fn not_dumpable(&mut self) -> Result<(), ()> {
        self.step("dumpable")
    }
    fn die_with_parent(&mut self) -> Result<(), ()> {
        self.step("pdeathsig")
    }
    fn inherited_fds(&mut self) -> Result<Vec<i32>, ()> {
        self.step("fds")?;
        Ok(self.fds.clone())
    }
    fn chdir_root(&mut self) -> Result<(), ()> {
        self.step("chdir")
    }
    fn make_key_dir(&mut self, home: &str, uid: u32) -> Result<(), ()> {
        self.log.push(format!("mkdir {home} {uid}"));
        if self.fail == Some("mkdir") {
            Err(())
        } else {
            Ok(())
        }
    }
    fn drop_key(&mut self, home: &str, uid: u32, ids: approver::KeyIds) -> approver::KeyDrop {
        let (p, q) = (ids.private, ids.public);
        self.log
            .push(format!("drop {home} {uid} {} {} {} {}", p.0, p.1, q.0, q.1));
        self.drop
    }
    fn exec(&mut self, program: &str, args: &[&str], env: &[(&str, &str)]) {
        let env: Vec<String> = env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        if args.is_empty() {
            self.log.push(format!("exec {program} {}", env.join(" ")));
        } else {
            self.log.push(format!(
                "exec {program} [{}] {}",
                args.join(" "),
                env.join(" ")
            ));
        }
    }
    fn sweep(&mut self, uid: u32) -> bool {
        self.log.push(format!("sweep {uid}"));
        true
    }
}

const STEPS: [&str; 11] = [
    "ids",
    "regain",
    "setsid",
    "nnp",
    "nproc",
    "core",
    "dumpable",
    "pdeathsig",
    "parent",
    "fds",
    "chdir",
];

#[test]
fn the_helper_checks_then_hardens_then_executes_in_order() {
    let mut c = FakeCreds::new();
    let st = lower::main(&mut c, &os(&["front"]), Some("xterm"));
    assert_eq!(st, lower::status::EXEC_FAILED, "the fake exec returns");
    let mut want: Vec<String> = STEPS.iter().map(|s| s.to_string()).collect();
    want.push(format!(
        "exec /usr/libexec/pezate/pezate-setup-front PATH={} TERM=xterm",
        crate::CHILD_PATH
    ));
    assert_eq!(c.log, want);
    assert_eq!(c.calls, 2, "passwd and group read again");

    // TERM only for the front.
    let mut c = FakeCreds::new();
    lower::main(&mut c, &os(&["ai"]), Some("xterm"));
    assert_eq!(
        c.log.last().unwrap(),
        &format!(
            "exec /usr/libexec/pezate/pezate-setup-ai PATH={}",
            crate::CHILD_PATH
        )
    );
    let mut c = FakeCreds::new();
    lower::main(&mut c, &os(&["inspect"]), Some("xterm"));
    assert!(c
        .log
        .last()
        .unwrap()
        .starts_with("exec /usr/libexec/pezate/pezate-setup-inspect "));
    let mut c = FakeCreds::new();
    lower::main(&mut c, &os(&["front"]), Some("bad term"));
    assert!(!c.log.last().unwrap().contains("TERM"));

    let mut c = FakeCreds::new();
    assert_eq!(
        lower::main(&mut c, &os(&["sweep"]), None),
        lower::status::SWEPT
    );
    assert_eq!(c.log.last().unwrap(), "sweep 991");
}

#[test]
fn the_helper_refuses_before_exec_when_any_step_fails() {
    for s in STEPS {
        if s == "regain" {
            continue;
        }
        let mut c = FakeCreds::new();
        c.fail = Some(s);
        assert_eq!(
            lower::main(&mut c, &os(&["ai"]), None),
            lower::status::REFUSED,
            "{s}"
        );
        assert!(c.log.iter().all(|l| !l.starts_with("exec")), "{s}");
    }
    let refused = |c: &mut FakeCreds| {
        let st = lower::main(c, &os(&["front"]), None);
        st == lower::status::REFUSED && c.log.iter().all(|l| !l.starts_with("exec"))
    };
    let mut c = FakeCreds::new();
    c.regain = true;
    assert!(refused(&mut c), "root can be regained");
    let mut c = FakeCreds::new();
    c.ids.uids = [991, 991, 0, 991];
    assert!(refused(&mut c), "saved uid still root");
    let mut c = FakeCreds::new();
    c.ids.gids = [991, 0, 991, 991];
    assert!(refused(&mut c), "effective gid still root");
    let mut c = FakeCreds::new();
    c.ids.groups = 1;
    assert!(refused(&mut c), "a supplementary group left");
    let mut c = FakeCreds::new();
    c.fds = vec![5];
    assert!(refused(&mut c), "an inherited descriptor");
    let mut c = FakeCreds::new();
    c.threads = 2;
    assert!(refused(&mut c), "two threads");
    let mut c = FakeCreds::new();
    c.parent = (4242, 1);
    assert!(refused(&mut c), "the parent died");
    let mut c = FakeCreds::new();
    c.parent = (1, 1);
    assert!(refused(&mut c), "started by init");
    let mut c = FakeCreds::new();
    c.parent_uids = [0, 0, 0, 1000];
    assert!(refused(&mut c), "the parent is not root in every field");
    let mut c = FakeCreds::new();
    c.parent_uids = [991; 4];
    assert!(refused(&mut c), "adopted by a subreaper of another uid");
    for i in 0..3 {
        let mut c = FakeCreds::new();
        c.ids.caps[i] = 1 << 21;
        assert!(refused(&mut c), "a capability left in set {i}");
    }
    for argv in [&[][..], &["front", "x"][..], &["shell"][..], &["Front"][..]] {
        let mut c = FakeCreds::new();
        assert_eq!(lower::main(&mut c, &os(argv), None), lower::status::USAGE);
        assert!(c.log.is_empty());
    }
}

#[test]
fn roles_map_to_the_fixed_programs() {
    let p = Paths::production();
    assert_eq!(
        Role::parse("front").unwrap().program(&p),
        Some("/usr/libexec/pezate/pezate-setup-front")
    );
    assert_eq!(Role::parse("sweep").unwrap().program(&p), None);
    assert_eq!(p.config_apply, "/usr/sbin/pezate-config-apply");
    assert_eq!(p.marker, "/etc/pezate/polkit-applied");
}

// ------------------------------------------------------- dependencies

#[test]
fn dependencies_stay_small() {
    let manifest: toml::Table = toml::from_str(
        &std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap(),
    )
    .unwrap();
    let deps: Vec<&String> = manifest["dependencies"]
        .as_table()
        .unwrap()
        .keys()
        .collect();
    assert_eq!(deps, ["pezate-i18n", "pezate-safe-open", "rustix"]);
}

// ------------------------------------------------ terminal, fds, ids

#[test]
fn the_terminal_reset_writes_exactly_the_fixed_bytes() {
    let mut out = Vec::new();
    real::write_reset(&mut out).unwrap();
    assert_eq!(
        out,
        b"\x1b[?1049l\x0f\x1b(B\x1b[0m\x1b]104\x07\x1b]110\x07\x1b]111\x07\x1b[r\x1b[?6l\x1b[?7h\x1b[?25h\x1b[H\x1b[2J"
    );
    // Leaving the alternate screen restores the saved attributes, so it
    // comes before the attributes are reset.
    let pos = |needle: &[u8]| out.windows(needle.len()).position(|w| w == needle).unwrap();
    assert!(pos(b"\x1b[?1049l") < pos(b"\x1b[0m"));
    assert!(pos(b"\x1b[0m") < pos(b"\x1b[2J"));
    // A writer that fails reports it.
    struct Broken;
    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert!(real::write_reset(&mut Broken).is_err());
}

#[test]
fn a_terminal_that_cannot_be_restored_means_no_hand_off() {
    let mut h = Fake::new();
    h.restore_ok = false;
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("terminal_unwritable"));
    assert_eq!(end.exit_code(), 31);
    assert!(!h.started("hand_off"));
    assert!(h.handed.is_none());
}

#[test]
fn nonblock_is_cleared() {
    use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
    let (r, w) = rustix::pipe::pipe().unwrap();
    fcntl_setfl(&w, OFlags::NONBLOCK).unwrap();
    assert!(fcntl_getfl(&w).unwrap().contains(OFlags::NONBLOCK));
    real::clear_nonblock(&w).unwrap();
    assert!(!fcntl_getfl(&w).unwrap().contains(OFlags::NONBLOCK));
    // Already clear: no change, no error.
    real::clear_nonblock(&r).unwrap();
    assert!(!fcntl_getfl(&r).unwrap().contains(OFlags::NONBLOCK));
}

/// Set in the environment of a copy of this test binary that runs one
/// terminal test in a session of its own (see [`run_child`]).
const TTY_CHILD_ENV: &str = "PEZATE_SETUP_ROOT_TTY_CHILD";

/// Run `test` again in a copy of this test binary, with
/// [`TTY_CHILD_ENV`] set and standard input from `/dev/null`; under
/// `script(1)` (a new pseudo-terminal as its controlling terminal and fd
/// 0 to 2) when `under_script`. `None` when `script` is not there.
fn run_child(test: &str, under_script: bool) -> Option<std::process::Output> {
    use std::process::{Command, Stdio};
    let me = std::env::current_exe().unwrap();
    let args = ["--exact", test, "--nocapture", "--test-threads=1"];
    let mut cmd = if under_script {
        let me = me.to_str().unwrap();
        assert!(!me.contains('\''));
        let line = format!("'{me}' {}", args.join(" "));
        let mut c = Command::new("script");
        c.args(["-qec", &line, "/dev/null"]);
        c
    } else {
        let mut c = Command::new(me);
        c.args(args);
        c
    };
    cmd.env(TTY_CHILD_ENV, "1").stdin(Stdio::null());
    match cmd.output() {
        Ok(o) => Some(o),
        Err(e) if under_script && e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("{e}"),
    }
}

/// The master side of a new pseudo-terminal (pts(4)): a terminal that is
/// nobody's controlling terminal. `None` when the system has no
/// `/dev/ptmx`.
fn other_terminal() -> Option<std::os::fd::OwnedFd> {
    use rustix::fs::{open, Mode, OFlags};
    open(
        "/dev/ptmx",
        OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .ok()
}

#[test]
fn tty_nr_is_read_after_the_last_parenthesis() {
    let line = |comm: &str, nr: &str| format!("4242 ({comm}) S 1 4242 4242 {nr} 4242 4194560 0\n");
    assert_eq!(
        real::tty_nr_from_stat(line("pezate-setup-ro", "34817").as_bytes()),
        Some(34817)
    );
    // comm with spaces, parentheses and a forged field list.
    let odd = line("a) S 1 2 3 99999 (b", "34816");
    assert_eq!(real::tty_nr_from_stat(odd.as_bytes()), Some(34816));
    assert_eq!(real::tty_nr_from_stat(line(") )", "0").as_bytes()), Some(0));
    assert_eq!(
        real::tty_nr_from_stat(line("", "-1").as_bytes()),
        Some(u32::MAX)
    );
    for bad in [
        "",
        "4242",
        "4242 (x",
        "4242 x) S 1 2 3 4",
        "(x) S 1 2 3 4",
        "x2 (x) S 1 2 3 4",
        "4242 )x( S 1 2 3 4",
        "4242 (x) S 1 2 3",
        "4242 (x) S 1 2 3 tty",
        "4242 (x) SS 1 2 3 4",
        "4242 (x) S 1 2 three 4",
        "4242 (x) S 1 2 3 4294967296",
        "4242 (x) S 1 2 3 2147483648",
    ] {
        assert_eq!(real::tty_nr_from_stat(bad.as_bytes()), None, "{bad}");
    }
    assert_eq!(
        real::tty_nr_from_stat(b"4242 (\xff) S 1 2 3 34817"),
        Some(34817)
    );
    assert_eq!(real::tty_nr_from_stat(b"4242 (x) S 1 2 3 \xff"), None);
}

#[test]
fn tty_nr_is_decoded_as_proc_5_lays_it_out() {
    // /dev/pts/1: major 136, minor 1.
    assert_eq!(real::decode_tty_nr(0x8801), (136, 1));
    // /dev/tty1: major 4, minor 1.
    assert_eq!(real::decode_tty_nr(0x0401), (4, 1));
    // /dev/pts/300: the minor number's bits above 7 are in bits 31 to 20.
    assert_eq!(real::decode_tty_nr(0x0010_882c), (136, 300));
    // The largest minor number (20 bits): a negative %d in the file.
    assert_eq!(real::decode_tty_nr(0xfff0_88ff), (136, 0xf_ffff));
    assert_eq!(real::decode_tty_nr(0), (0, 0));
}

#[test]
fn only_the_controlling_terminal_passes() {
    use rustix::fs::{fstat, makedev, FileType};
    let null = std::fs::File::open("/dev/null").unwrap();
    let mut st = fstat(&null).unwrap();
    st.st_rdev = makedev(136, 300);
    assert!(real::is_controlling_terminal(&st, true, 0x0010_882c));
    // Another terminal: a different minor, or a different major.
    assert!(!real::is_controlling_terminal(&st, true, 0x8801));
    assert!(!real::is_controlling_terminal(&st, true, 0x0010_042c));
    // Not our session's terminal.
    assert!(!real::is_controlling_terminal(&st, false, 0x0010_882c));
    // No controlling terminal.
    st.st_rdev = makedev(0, 0);
    assert!(!real::is_controlling_terminal(&st, true, 0));
    // Not a character device.
    st.st_rdev = makedev(136, 300);
    st.st_mode = (st.st_mode & !(FileType::CharacterDevice.as_raw_mode()))
        | FileType::BlockDevice.as_raw_mode();
    assert!(!real::is_controlling_terminal(&st, true, 0x0010_882c));
}

#[test]
fn fd_0_that_is_not_a_terminal_is_refused() {
    let null = std::fs::File::open("/dev/null").unwrap();
    assert!(real::open_terminal("/dev/null", "/proc/self/stat", null.as_fd()).is_err());
    let d = tmp("tty");
    let f = d.join("plain");
    std::fs::write(&f, "x").unwrap();
    let plain = std::fs::File::open(&f).unwrap();
    assert!(real::open_terminal("/dev/null", "/proc/self/stat", plain.as_fd()).is_err());
    assert!(real::open_terminal(f.to_str().unwrap(), "/proc/self/stat", null.as_fd()).is_err());
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn fd_0_that_is_another_terminal_is_refused() {
    let Some(other) = other_terminal() else {
        eprintln!("no /dev/ptmx: skipped");
        return;
    };
    assert!(rustix::termios::isatty(&other));
    assert!(real::open_terminal("/dev/null", "/proc/self/stat", other.as_fd()).is_err());
}

#[test]
fn no_controlling_terminal_is_refused() {
    if std::env::var_os(TTY_CHILD_ENV).is_some() {
        // A copy of this binary, not a process group leader: a new
        // session has no controlling terminal (setsid(2)).
        rustix::process::setsid().unwrap();
        let stdin = std::io::stdin();
        assert!(real::open_terminal("/dev/tty", "/proc/self/stat", stdin.as_fd()).is_err());
        if let Some(other) = other_terminal() {
            assert!(real::open_terminal("/dev/null", "/proc/self/stat", other.as_fd()).is_err());
        }
        println!("tty-child-ok");
        return;
    }
    let out = run_child("tests::no_controlling_terminal_is_refused", false).unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("tty-child-ok"), "{text}");
}

#[test]
fn the_front_gets_its_own_open_of_the_controlling_terminal() {
    use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
    use rustix::io::{fcntl_getfd, FdFlags};
    if std::env::var_os(TTY_CHILD_ENV).is_some() {
        // Under script(1): fd 0 is the controlling terminal.
        let stdin = std::io::stdin();
        let like = stdin.as_fd();
        let fd = real::open_terminal("/dev/tty", "/proc/self/stat", like).unwrap();
        assert!(fcntl_getfd(&fd).unwrap().contains(FdFlags::CLOEXEC));
        assert!(fcntl_getfl(&fd).unwrap().contains(OFlags::RDWR));
        // A new open file description: O_NONBLOCK set on it does not
        // reach the launcher's descriptor.
        fcntl_setfl(&fd, OFlags::NONBLOCK | OFlags::RDWR).unwrap();
        assert!(!fcntl_getfl(like).unwrap().contains(OFlags::NONBLOCK));
        // A stat line whose tty_nr names another terminal, or none.
        let d = tmp("ttynr");
        for nr in ["0", "1025"] {
            let f = d.join(nr);
            std::fs::write(&f, format!("1 (x) S 1 1 1 {nr} 1\n")).unwrap();
            assert!(real::open_terminal("/dev/tty", f.to_str().unwrap(), like).is_err());
        }
        assert!(real::open_terminal("/dev/tty", d.join("none").to_str().unwrap(), like).is_err());
        std::fs::remove_dir_all(d).unwrap();
        // Another terminal, while there is a controlling one.
        if let Some(other) = other_terminal() {
            assert!(real::open_terminal("/dev/tty", "/proc/self/stat", other.as_fd()).is_err());
        }
        let null = std::fs::File::open("/dev/null").unwrap();
        assert!(real::open_terminal("/dev/tty", "/proc/self/stat", null.as_fd()).is_err());
        println!("tty-child-ok");
        return;
    }
    let Some(out) = run_child(
        "tests::the_front_gets_its_own_open_of_the_controlling_terminal",
        true,
    ) else {
        eprintln!("no script(1): skipped");
        return;
    };
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{text}");
    assert!(text.contains("tty-child-ok"), "{text}");
}

#[test]
fn the_front_is_not_given_a_duplicate_of_fd_0() {
    let src =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/real.rs")).unwrap();
    assert!(!src.contains("try_clone_to_owned"));
    assert!(src.contains("open_terminal(\"/dev/tty\""));
}

#[test]
fn the_program_a_process_runs_is_read_from_its_exe_link() {
    let d = fake_proc(&[(30, &status([991; 4]))]);
    std::os::unix::fs::symlink(
        "/usr/libexec/pezate/pezate-setup-ai",
        d.join("30").join("exe"),
    )
    .unwrap();
    assert!(procs::runs(&d, 30, "/usr/libexec/pezate/pezate-setup-ai"));
    assert!(!procs::runs(
        &d,
        30,
        "/usr/libexec/pezate/pezate-setup-lower"
    ));
    assert!(!procs::runs(&d, 31, "/usr/libexec/pezate/pezate-setup-ai"));
    std::fs::remove_dir_all(&d).unwrap();
    // A deleted program shows " (deleted)" and does not match.
    let d = fake_proc(&[(32, &status([991; 4]))]);
    std::os::unix::fs::symlink(
        "/usr/libexec/pezate/pezate-setup-ai (deleted)",
        d.join("32").join("exe"),
    )
    .unwrap();
    assert!(!procs::runs(&d, 32, "/usr/libexec/pezate/pezate-setup-ai"));
    std::fs::remove_dir_all(d).unwrap();
    // The real /proc: this test process runs its own executable.
    let me = std::env::current_exe().unwrap();
    assert!(procs::runs(
        Path::new("/proc"),
        std::process::id(),
        me.to_str().unwrap()
    ));
}

#[test]
fn capabilities_are_read_from_status() {
    let text = "Uid:\t991\t991\t991\t991\nGid:\t991\t991\t991\t991\nGroups:\t\n\
        CapPrm:\t0000000000000000\nCapEff:\t0000000000200000\nCapAmb:\t0000000000000001\n";
    let ids = real::status_ids(text).unwrap();
    assert_eq!(ids.caps, [0x20_0000, 0, 1]);
    // A missing line refuses rather than count as zero.
    assert!(real::status_ids(&text.replace("CapAmb", "CapXyz")).is_none());
    // The real file has all three.
    assert!(real::status_ids(&std::fs::read_to_string("/proc/self/status").unwrap()).is_some());
}

#[test]
fn hardening_comes_first_and_its_failure_starts_nothing() {
    let mut h = Fake::new();
    h.harden_ok = false;
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("harden_failed"));
    assert_eq!(end.exit_code(), 28);
    assert_eq!(h.log, ["harden"]);
}

#[test]
fn an_inherited_descriptor_stops_the_setup_before_anything_else() {
    let mut h = Fake::new();
    h.inherited = Ok(vec![5]);
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("fds_inherited"));
    assert_eq!(end.exit_code(), 28);
    assert_eq!(h.log, ["harden", "fds"]);
    assert_eq!(h.said, [crate::FDS_INHERITED_LINE]);
    // The line names no descriptor: a fixed sentence.
    assert!(!crate::FDS_INHERITED_LINE.contains('5'));
    assert!(crate::FDS_INHERITED_LINE.is_ascii());
    // When they cannot be listed: refused too, as a failed preparation.
    let mut h = Fake::new();
    h.inherited = Err(());
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("harden_failed"));
    assert_eq!(h.log, ["harden", "fds"]);
    assert!(h.said.is_empty());
}

#[test]
fn the_real_inherited_descriptors_are_seen() {
    // A pipe made without O_CLOEXEC is listed; one made with it is not.
    let (r, w) = rustix::pipe::pipe().unwrap();
    let raw = std::os::fd::AsRawFd::as_raw_fd(&r);
    let found = real::inherited_fds(Path::new("/proc")).unwrap();
    assert!(found.contains(&raw), "{found:?}");
    rustix::io::fcntl_setfd(&r, rustix::io::FdFlags::CLOEXEC).unwrap();
    let found = real::inherited_fds(Path::new("/proc")).unwrap();
    assert!(!found.contains(&raw), "{found:?}");
    drop((r, w));
}

#[test]
fn a_config_closed_to_others_is_not_sent_to_the_front() {
    let mut h = Fake::new();
    h.config_public = false;
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("config_not_public"));
    assert_eq!(end.exit_code(), 27);
    assert!(!h.children());
}

#[test]
fn the_config_reader_requires_others_to_read_when_asked() {
    use std::os::unix::fs::PermissionsExt;
    let me = std::fs::metadata("/proc/self").unwrap().uid();
    let d = tmp("public");
    std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
    let f = d.join("pezate.toml");
    std::fs::write(&f, "a = 1\n").unwrap();
    let path = f.to_str().unwrap().to_string();
    if !path
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c))
    {
        std::fs::remove_dir_all(d).unwrap();
        return;
    }
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(real::read_owned_file_with(&path, me, 100, true).is_ok());
    // Group and others must both read it, as pezate-config-apply
    // requires (its check_config_mode): 0604 and 0640 are refused here,
    // before the dialogue, not later as config_invalid.
    for mode in [0o640, 0o604, 0o600, 0o400] {
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            real::read_owned_file_with(&path, me, 100, true),
            Err(real::ReadFail::NotPublic),
            "{mode:o}"
        );
    }
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
    assert!(real::read_owned_file_with(&path, me, 100, true).is_ok());
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert!(real::read_owned_file_with(&path, me, 100, false).is_ok());
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn the_config_limit_is_the_writers() {
    assert_eq!(crate::CONFIG_MAX, pezate_config::MAX_BYTES);
    // The writer's mode rule, read from its source as text (the crate
    // is not linked here): group and others must read the file.
    let writer = include_str!("../../pezate-config-apply/src/lib.rs");
    assert!(writer.contains("if mode & 0o044 != 0o044 {"));
}

#[test]
fn pezate_toml_holds_no_secret_by_design() {
    // The front receives pezate.toml unchanged (and only when others may
    // read it anyway). pezate-config refuses every form in which it could
    // carry a secret: the old Slack webhook key unless empty, a key in the
    // AI table, user information, a query or a fragment in the AI
    // endpoint (all refused by `parse` itself), and a webhook URL or key
    // in the notify table (they live in their own files, named by path
    // only).
    let refused = |text: &str| match pezate_config::parse(text.as_bytes()) {
        Err(_) => true,
        Ok(c) => pezate_config::ai::check(&c.ai).is_err(),
    };
    let secret_in_config = [
        "[notify]\nslack_webhook = \"https://hooks.example.invalid/T0/B0/x\"\n",
        "[ai]\napi_key = \"sk-test-SYNTHETIC\"\n",
        "[ai]\nkey = \"sk-test-SYNTHETIC\"\n",
        "[ai]\nendpoint = \"https://user:sk-test@ai.example.invalid/v1\"\n",
        "[ai]\nendpoint = \"https://ai.example.invalid/v1?key=sk-test\"\n",
        "[notify]\nwebhook_url = \"https://hooks.example.invalid/x\"\n",
        "[notify]\nwebhook_key = \"sk-test-SYNTHETIC\"\n",
        "[notify]\ntoken = \"sk-test-SYNTHETIC\"\n",
    ];
    for text in secret_in_config {
        assert!(refused(text), "{text}");
    }
    assert_eq!(
        pezate_config::parse(secret_in_config[0].as_bytes())
            .unwrap_err()
            .code,
        pezate_config::SECRET_IN_CONFIG
    );
    // The empty file is accepted: the refusals above are about the keys.
    assert!(!refused(""));
    assert!(!refused(
        "[ai]\nendpoint = \"https://ai.example.invalid/v1\"\n"
    ));
}

// ------------------------------------------------- the approval key

fn alice() -> Human {
    Human {
        uid: 1000,
        gid: 1000,
        name: "alice".into(),
        home: "/home/alice".into(),
        shell: "/bin/bash".into(),
    }
}

#[test]
fn the_key_paths_are_the_cli_ones() {
    use pezate_config::approval_key;
    assert_eq!(approver::KEY_DIR, approval_key::DIR);
    assert_eq!(approver::KEY_NAME, approval_key::NAME);
    assert_eq!(
        format!("{}/{}", approver::KEY_DIR, approver::PUB_NAME),
        approval_key::PUBLIC
    );
    let (dir, private) = approver::key_paths("/home/alice");
    assert_eq!(dir, "/home/alice/.config/pezate");
    assert_eq!(private, format!("/home/alice/{}", approval_key::PRIVATE));
}

#[test]
fn names_for_signers_d_and_usermod_are_narrow() {
    use crate::account::name_ok;
    for good in ["alice", "_svc", "a.b", "user-1", "x", &"a".repeat(32)] {
        assert!(name_ok(good), "{good}");
    }
    for bad in [
        "",
        "-alice",
        "--help",
        "/etc",
        "a/b",
        "..",
        "a..b",
        ".alice",
        "Alice",
        "1alice",
        "al ice",
        "alice\n",
        "alice$",
        "ali\u{e9}",
        &"a".repeat(33),
    ] {
        assert!(!name_ok(bad), "{bad:?}");
    }
}

#[test]
fn only_a_person_gets_the_key_and_the_group() {
    use crate::account::approver_refusal;
    assert_eq!(approver_refusal(&alice()), None);
    let with = |f: &dyn Fn(&mut Human)| {
        let mut h = alice();
        f(&mut h);
        approver_refusal(&h)
    };
    assert_eq!(with(&|h| h.name = "-alice".into()), Some("name"));
    assert_eq!(with(&|h| h.name = "a..b".into()), Some("name"));
    assert_eq!(with(&|h| h.name = "root".into()), Some("service_user"));
    // Every service user of the package, whatever uid and shell it has.
    for name in pezate_approval::SERVICE_USERS {
        assert_eq!(
            with(&|h| h.name = name.into()),
            Some("service_user"),
            "{name}"
        );
    }
    assert_eq!(with(&|h| h.uid = 999), Some("system_uid"));
    assert_eq!(with(&|h| h.uid = 0), Some("system_uid"));
    assert_eq!(with(&|h| h.uid = 65534), Some("system_uid"));
    assert_eq!(
        with(&|h| h.shell = "/usr/sbin/nologin".into()),
        Some("no_login")
    );
    assert_eq!(with(&|h| h.shell = "/bin/false".into()), Some("no_login"));
    for home in ["", "/", "home/alice", "/home/../root", "/home/al ice"] {
        assert_eq!(with(&|h| h.home = home.into()), Some("home"), "{home}");
    }
    // check_sudo carries the home and the shell of the passwd line.
    let h = check_sudo(Some("1000"), Some("1000"), Some("alice"), PASSWD)
        .unwrap()
        .unwrap();
    assert_eq!(
        (h.home.as_str(), h.shell.as_str()),
        ("/home/alice", "/bin/bash")
    );
}

#[test]
fn the_public_key_line_is_one_ed25519_key() {
    let want = Some(PUBKEY.to_string());
    assert_eq!(approver::pubkey_line(PUBKEY.as_bytes()), want);
    assert_eq!(
        approver::pubkey_line(format!("{PUBKEY} alice@host\n").as_bytes()),
        want,
        "the comment is dropped"
    );
    let sk = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t";
    assert_eq!(approver::pubkey_line(sk.as_bytes()).as_deref(), Some(sk));
    for bad in [
        String::new(),
        "ssh-rsa AAAAB3NzaC1yc2E".to_string(),
        format!("{PUBKEY} \"quoted\""),
        format!("{PUBKEY} back\\slash"),
        format!("{PUBKEY}\n{PUBKEY}"),
        format!("{PUBKEY}\r\n"),
        format!("{PUBKEY}\n\n"),
        format!("command=\"x\" {PUBKEY}"),
        "ssh-ed25519  AAAA".to_string(),
        "ssh-ed25519 AA!A".to_string(),
        format!("{PUBKEY} {}", "c".repeat(approver::PUBKEY_MAX)),
        format!("pezate-test-not-a-real-private-key\n{PRIVATE_CANARY}\n"),
    ] {
        assert_eq!(approver::pubkey_line(bad.as_bytes()), None, "{bad:?}");
    }
    assert!(approver::same_key(PUBKEY, PUBKEY));
    assert!(!approver::same_key(PUBKEY, &PUBKEY.replace("AEB", "AEC")));
}

#[test]
fn the_launcher_frame_has_the_fixed_form() {
    assert_eq!(
        approver::launcher_frame(None).unwrap(),
        r#"{"schema":"pezate-setup-launcher/1"}"#
    );
    assert_eq!(
        approver::launcher_frame(Some((PUBKEY, "alice"))).unwrap(),
        format!(
            r#"{{"schema":"pezate-setup-launcher/1","signer_pubkey":"{PUBKEY}","signer_name":"alice","group_user":"alice"}}"#
        )
    );
    // Nothing that would need an escape, and no refused name.
    assert_eq!(approver::launcher_frame(Some((PUBKEY, "-alice"))), None);
    assert_eq!(approver::launcher_frame(Some((PUBKEY, "a\"b"))), None);
    let with_comment = format!("{PUBKEY} x\"y");
    assert_eq!(
        approver::launcher_frame(Some((&with_comment, "alice"))),
        None
    );
}

#[test]
fn ssh_keygen_gets_fixed_arguments_and_no_passphrase() {
    let (_, private) = approver::key_paths("/home/alice");
    let args = approver::keygen_args(&private);
    assert_eq!(
        args,
        [
            "-t",
            "ed25519",
            "-C",
            "pezate-approval",
            "-f",
            "/home/alice/.config/pezate/approval_ed25519"
        ]
    );
    // No -N (and no -P): ssh-keygen asks for the passphrase itself.
    assert!(!args
        .iter()
        .any(|a| a.starts_with("-N") || a.starts_with("-P")));
    assert_eq!(
        approver::keycheck_args(&private),
        ["-y", "-f", "/home/alice/.config/pezate/approval_ed25519"]
    );
}

fn launcher_of(h: &Fake) -> String {
    String::from_utf8(h.launcher.clone().unwrap()).unwrap()
}

#[test]
fn a_new_key_is_made_as_the_person_and_handed_on_fd_3() {
    let mut h = Fake::new();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    let frame = launcher_of(&h);
    assert!(
        frame.contains(&format!("\"signer_pubkey\":\"{PUBKEY}\"")),
        "{frame}"
    );
    assert!(frame.contains("\"group_user\":\"alice\""));
    // The comment of the file is not carried.
    assert!(!frame.contains("pezate-approval\""));
    assert!(h.said.contains(&approver::KEY_CREATE_LINE.to_string()));
    assert!(h.said.contains(&approver::KEY_PASSPHRASE_LINE.to_string()));
}

#[test]
fn an_existing_pair_is_checked_with_ssh_keygen_y() {
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Both)].into();
    h.key_child = Ok(Some(format!("{PUBKEY} other-comment\n").into_bytes()));
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert!(h.started("key_child 1000 Check"));
    assert!(launcher_of(&h).contains(PUBKEY));
    assert!(h.said.contains(&approver::KEY_CHECK_LINE.to_string()));

    // A public key that is not the private key's: not used, nothing
    // handed off.
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Both)].into();
    h.key_child = Ok(Some(PUBKEY.replace("AEB", "AEC").into_bytes()));
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_mismatch")
    );
    assert!(!h.started("hand_off"));
    assert!(h.said.contains(&approver::KEY_MISMATCH_LINE.to_string()));
}

#[test]
fn half_a_pair_stops_before_any_child() {
    for state in [
        KeyState::PrivateOnly,
        KeyState::PublicOnly,
        KeyState::NotRegular,
    ] {
        let mut h = Fake::new();
        h.key_states = [Ok(state)].into();
        assert_eq!(
            run(&mut h, &os(&["en"])),
            End::Refused("approval_key_unusable"),
            "{state:?}"
        );
        assert!(!h.children() && !h.started("hand_off"));
        assert_eq!(h.said, [approver::KEY_UNUSABLE_LINE]);
    }
    // The place changed while the setup ran: the same stop, at the end.
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Neither), Ok(KeyState::PrivateOnly)].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_unusable")
    );
    assert!(h.children() && !h.started("hand_off"));
    assert!(!h.log.iter().any(|l| l.starts_with("key_child")));
}

#[test]
fn a_key_child_that_fails_writes_nothing() {
    for code in ["approval_key_failed", "setup_child_survived"] {
        let mut h = Fake::new();
        h.key_child = Err(code);
        assert_eq!(run(&mut h, &os(&["en"])), End::Refused(code));
        assert!(!h.started("hand_off"));
        assert_eq!(
            h.said.contains(&approver::KEY_FAILED_LINE.to_string()),
            code == "approval_key_failed"
        );
    }
    // A public key file that is not one key line is not used.
    let mut h = Fake::new();
    h.user_pub = Ok(format!("pezate-test-not-a-real-private-key\n{PRIVATE_CANARY}\n").into_bytes());
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_unusable")
    );
    assert!(!h.started("hand_off"));
    let mut h = Fake::new();
    h.user_pub = Err(approver::PubReadError::Unusable);
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_unusable")
    );
}

#[test]
fn a_kernel_without_openat2_names_that_cause_and_writes_nothing() {
    let mut h = Fake::new();
    h.user_pub = Err(approver::PubReadError::NoOpenat2);
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_no_openat2")
    );
    assert!(!h.started("hand_off"));
    assert!(h.said.contains(&approver::KEY_NO_OPENAT2_LINE.to_string()));
    assert!(!h.said.contains(&approver::KEY_UNUSABLE_LINE.to_string()));
    assert_eq!(crate::exit_code("approval_key_no_openat2"), 27);
    let l = approver::KEY_NO_OPENAT2_LINE;
    assert!(l.is_ascii() && l.contains("openat2(2)") && l.contains("nothing was written"));
    assert!(l.contains("\"2. Allow yourself to approve\""));
}

#[test]
fn the_private_key_never_leaves_the_person() {
    // Whatever the files hold, the canary of a private key reaches no
    // line said, no step, no frame.
    for user_pub in [
        format!("{PUBKEY} {PRIVATE_CANARY}\n"),
        format!("{PRIVATE_CANARY}\n"),
    ] {
        let mut h = Fake::new();
        h.user_pub = Ok(user_pub.into_bytes());
        let _ = run(&mut h, &os(&["en"]));
        let frame = h.launcher.clone().map(|f| String::from_utf8(f).unwrap());
        for text in h.said.iter().chain(h.log.iter()).chain(frame.iter()) {
            assert!(!text.contains(PRIVATE_CANARY), "{text}");
        }
    }
}

#[test]
fn no_person_or_a_refused_one_gets_no_key_step() {
    // Root's own shell.
    let mut h = Fake::new();
    for k in ["SUDO_UID", "SUDO_GID", "SUDO_USER"] {
        h.env.remove(k);
    }
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(launcher_of(&h), r#"{"schema":"pezate-setup-launcher/1"}"#);
    assert!(!h.log.iter().any(|l| l.starts_with("key_")));
    // A person the rules refuse (a login name of a service, here with no
    // login shell): the setup goes on with no key step.
    let mut h = Fake::new();
    let passwd = PASSWD.replace(
        "alice:x:1000:1000:Alice:/home/alice:/bin/bash",
        "alice:x:1000:1000:Alice:/home/alice:/usr/sbin/nologin",
    );
    h.files
        .insert("/etc/passwd".into(), Ok(Some(passwd.into_bytes())));
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(launcher_of(&h), r#"{"schema":"pezate-setup-launcher/1"}"#);
    assert!(!h.log.iter().any(|l| l.starts_with("key_")));
    // A home root cannot walk with no link: no key step either.
    let mut h = Fake::new();
    h.key_states = [Err(())].into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(launcher_of(&h), r#"{"schema":"pezate-setup-launcher/1"}"#);
    assert!(!h.log.iter().any(|l| l.starts_with("key_child")));
}

fn key_creds(uid: u32) -> FakeCreds {
    let mut c = FakeCreds::new();
    c.ids = Ids {
        uids: [uid; 4],
        gids: [uid; 4],
        groups: 0,
        caps: [0; 3],
    };
    c
}

#[test]
fn the_key_child_runs_as_the_person_then_ssh_keygen() {
    let mut c = key_creds(1000);
    let st = lower::main(&mut c, &os(&["keygen"]), Some("xterm"));
    assert_eq!(st, lower::status::EXEC_FAILED, "the fake exec returns");
    assert_eq!(
        c.log,
        [
            "ids",
            "regain",
            "nnp",
            "core",
            "dumpable",
            "pdeathsig",
            "parent",
            "fds",
            "chdir",
            "mkdir /home/alice 1000",
            &format!(
                "exec /usr/bin/ssh-keygen [-t ed25519 -C pezate-approval -f \
                 /home/alice/.config/pezate/approval_ed25519] PATH={}",
                crate::CHILD_PATH
            ),
        ]
    );
    let mut c = key_creds(1000);
    lower::main(&mut c, &os(&["keycheck"]), None);
    assert_eq!(
        c.log.last().unwrap(),
        &format!(
            "exec /usr/bin/ssh-keygen [-y -f /home/alice/.config/pezate/approval_ed25519] PATH={}",
            crate::CHILD_PATH
        )
    );
    assert!(!c.log.iter().any(|l| l.starts_with("mkdir")));
}

/// A change made to the credentials of a key child, for one case.
type CredsChange = Box<dyn Fn(&mut FakeCreds)>;

#[test]
fn the_key_child_refuses_anyone_but_a_person() {
    // As pezate-setup, as root, with a supplementary group, with a
    // capability, able to regain root, or the directory not made.
    let cases: Vec<(&str, CredsChange)> = vec![
        ("setup user", Box::new(|c| *c = key_creds(991))),
        ("root", Box::new(|c| *c = key_creds(0))),
        ("no such uid", Box::new(|c| *c = key_creds(1234))),
        ("groups", Box::new(|c| c.ids.groups = 1)),
        ("gid", Box::new(|c| c.ids.gids = [27; 4])),
        ("cap", Box::new(|c| c.ids.caps = [1, 0, 0])),
        ("regain", Box::new(|c| c.regain = true)),
        ("mkdir", Box::new(|c| c.fail = Some("mkdir"))),
        ("fds", Box::new(|c| c.fds = vec![5])),
        ("parent", Box::new(|c| c.parent_uids = [1000; 4])),
    ];
    for (why, f) in cases {
        let mut c = key_creds(1000);
        f(&mut c);
        assert_eq!(
            lower::main(&mut c, &os(&["keygen"]), None),
            lower::status::REFUSED,
            "{why}"
        );
        assert!(!c.log.iter().any(|l| l.starts_with("exec")), "{why}");
    }
}

// -------------------------------------- root reads the public key only

fn key_home() -> (PathBuf, u32) {
    let home = tmp("home");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o755)).unwrap();
    let uid = std::fs::metadata(&home).unwrap().uid();
    (home, uid)
}

#[test]
fn the_key_place_is_made_and_classified_with_no_link() {
    let (home, uid) = key_home();
    let h = home.to_str().unwrap();
    assert_eq!(real::key_state(h, uid), Ok(KeyState::Neither));
    real::make_key_dir(h, uid).unwrap();
    let dir = home.join(".config/pezate");
    assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
    assert_eq!(real::key_state(h, uid), Ok(KeyState::Neither));
    std::fs::write(dir.join("approval_ed25519"), PRIVATE_CANARY).unwrap();
    assert_eq!(real::key_state(h, uid), Ok(KeyState::PrivateOnly));
    std::fs::write(dir.join("approval_ed25519.pub"), PUBKEY).unwrap();
    assert_eq!(real::key_state(h, uid), Ok(KeyState::Both));
    std::fs::remove_file(dir.join("approval_ed25519")).unwrap();
    assert_eq!(real::key_state(h, uid), Ok(KeyState::PublicOnly));
    std::os::unix::fs::symlink("/etc/passwd", dir.join("approval_ed25519")).unwrap();
    assert_eq!(real::key_state(h, uid), Ok(KeyState::NotRegular));
    // Another owner of the home: refused.
    assert_eq!(real::key_state(h, uid + 1), Err(()));
    // A link as .config: refused, also for the child that makes it.
    let (home2, _) = key_home();
    std::os::unix::fs::symlink(&dir, home2.join(".config")).unwrap();
    let h2 = home2.to_str().unwrap();
    assert_eq!(real::key_state(h2, uid), Err(()));
    assert_eq!(real::make_key_dir(h2, uid), Err(()));
    std::fs::remove_dir_all(&home).unwrap();
    std::fs::remove_dir_all(&home2).unwrap();
}

#[test]
fn the_public_key_is_read_only_as_a_regular_file_of_the_person() {
    let (home, uid) = key_home();
    let h = home.to_str().unwrap();
    real::make_key_dir(h, uid).unwrap();
    let dir = home.join(".config/pezate");
    let public = dir.join("approval_ed25519.pub");
    std::fs::write(&public, format!("{PUBKEY} c\n")).unwrap();
    std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        real::read_user_pub(h, uid).unwrap(),
        format!("{PUBKEY} c\n").into_bytes()
    );
    // Wrong owner.
    assert!(real::read_user_pub(h, uid + 1).is_err());
    // Writable by the group.
    std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o664)).unwrap();
    assert!(real::read_user_pub(h, uid).is_err());
    // Too large.
    std::fs::set_permissions(&public, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::write(&public, "a".repeat(approver::PUBKEY_MAX + 1)).unwrap();
    assert!(real::read_user_pub(h, uid).is_err());
    // A link to a readable file.
    std::fs::remove_file(&public).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &public).unwrap();
    assert!(real::read_user_pub(h, uid).is_err());
    // A FIFO: refused at once, the open does not wait for a writer.
    std::fs::remove_file(&public).unwrap();
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &public,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o644),
        0,
    )
    .unwrap();
    let t = std::time::Instant::now();
    assert!(real::read_user_pub(h, uid).is_err());
    assert!(t.elapsed() < Duration::from_secs(5));
    // A directory.
    std::fs::remove_file(&public).unwrap();
    std::fs::create_dir(&public).unwrap();
    assert!(real::read_user_pub(h, uid).is_err());
    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn ssh_keygen_must_be_roots_closed_to_writers_and_executable() {
    const REG: u32 = 0o100_000;
    assert!(real::program_mode_ok(0, REG | 0o755));
    assert!(real::program_mode_ok(0, REG | 0o711));
    assert!(real::program_mode_ok(0, REG | 0o500));
    // Not root's.
    assert!(!real::program_mode_ok(1000, REG | 0o755));
    // Group or others may write it.
    assert!(!real::program_mode_ok(0, REG | 0o775));
    assert!(!real::program_mode_ok(0, REG | 0o757));
    // Not executable.
    assert!(!real::program_mode_ok(0, REG | 0o644));
    // Not a regular file.
    assert!(!real::program_mode_ok(0, 0o040_000 | 0o755));
    assert!(!real::program_mode_ok(0, 0o120_000 | 0o777));
}

#[test]
fn the_private_key_is_the_same_file_from_its_making_to_its_use() {
    // Both files swapped together for another pair that matches: -y and
    // the .pub agree, but the private key's inode changed.
    for states in [KeyState::Neither, KeyState::Both] {
        let mut h = Fake::new();
        h.key_states = [Ok(states)].into();
        h.key_ids = [Ok((8, 42)), Ok((8, 43))].into();
        assert_eq!(
            run(&mut h, &os(&["en"])),
            End::Refused("approval_key_mismatch"),
            "{states:?}"
        );
        assert!(!h.started("hand_off"));
        assert_eq!(h.said.last().unwrap(), approver::KEY_REPLACED_LINE);
        assert_eq!(h.key_id_asked, 2);
    }
    // Another device, same inode: refused as well.
    let mut h = Fake::new();
    h.key_ids = [Ok((8, 42)), Ok((9, 42))].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_mismatch")
    );
    // Gone after -y: refused.
    let mut h = Fake::new();
    h.key_ids = [Ok((8, 42)), Err(())].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_mismatch")
    );
    // Not there (or not a regular file of the person) right after it was
    // made: unusable, -y is not run.
    let mut h = Fake::new();
    h.key_ids = [Err(())].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_unusable")
    );
    assert!(!h.started("key_child 1000 Check"));
    // The same file both times: handed off, asked exactly twice.
    let mut h = Fake::new();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert!(h.started("hand_off"));
    assert_eq!(h.key_id_asked, 2);
    let line = approver::KEY_REPLACED_LINE;
    assert!(line.is_ascii() && !line.contains("never"));
}

#[test]
fn the_real_private_key_id_follows_the_file() {
    let (home, uid) = key_home();
    let h = home.to_str().unwrap();
    assert!(real::private_key_id(h, uid).is_err());
    real::make_key_dir(h, uid).unwrap();
    let dir = home.join(".config/pezate");
    let private = dir.join("approval_ed25519");
    assert!(real::private_key_id(h, uid).is_err());
    std::fs::write(&private, PRIVATE_CANARY).unwrap();
    let first = real::private_key_id(h, uid).unwrap();
    assert_eq!(real::private_key_id(h, uid), Ok(first));
    // Another owner: refused.
    assert!(real::private_key_id(h, uid + 1).is_err());
    // Replaced by another file of the same content: another inode.
    let other = dir.join("other");
    std::fs::write(&other, PRIVATE_CANARY).unwrap();
    std::fs::rename(&other, &private).unwrap();
    let second = real::private_key_id(h, uid).unwrap();
    assert_ne!(second, first);
    // A link: refused.
    std::fs::remove_file(&private).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", &private).unwrap();
    assert!(real::private_key_id(h, uid).is_err());
    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn no_ssh_keygen_stops_before_any_child() {
    let mut h = Fake::new();
    h.ssh_keygen = false;
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_no_ssh_keygen")
    );
    assert!(!h.children() && !h.started("hand_off"));
    assert_eq!(h.said, [approver::KEY_NO_SSH_KEYGEN_LINE]);
    assert!(!h.log.iter().any(|l| l.starts_with("key_")));
    let line = approver::KEY_NO_SSH_KEYGEN_LINE;
    assert!(line.contains("openssh-client") && line.contains("2. Allow yourself to approve"));
    // With no person there is no key step, and ssh-keygen is not needed.
    let mut h = Fake::new();
    h.ssh_keygen = false;
    for k in ["SUDO_UID", "SUDO_GID", "SUDO_USER"] {
        h.env.remove(k);
    }
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert!(!h.started("ssh_keygen"));
}

#[test]
fn a_new_key_is_checked_with_ssh_keygen_y_before_it_is_used() {
    // ssh-keygen -y prints another key than the .pub now holds (a .pub
    // put there by another process of the person): not used.
    let mut h = Fake::new();
    h.key_child = Ok(Some(PUBKEY.replace("AEB", "AEC").into_bytes()));
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_mismatch")
    );
    assert!(h.started("key_child 1000 Create") && h.started("key_child 1000 Check"));
    assert!(!h.started("hand_off"));
    let said: Vec<&str> = h
        .said
        .iter()
        .map(String::as_str)
        .filter(|l| !l.is_empty())
        .collect();
    let heading = approver::key_step_heading();
    assert_eq!(
        said,
        [
            heading.as_str(),
            approver::KEY_STEP_HEADING,
            approver::KEY_CREATE_LINE,
            approver::KEY_PASSPHRASE_LINE,
            approver::KEY_RECHECK_LINE,
            approver::KEY_MISMATCH_LINE,
        ]
    );
    // -y that prints nothing usable is no match either.
    let mut h = Fake::new();
    h.key_child = Ok(None);
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_mismatch")
    );
    // ssh-keygen that fails to make the key: no -y, nothing handed off.
    let mut h = Fake::new();
    h.keygen = Err("approval_key_failed");
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_failed")
    );
    assert!(!h.started("key_child 1000 Check") && !h.started("hand_off"));
}

#[test]
fn the_key_lines_do_not_say_pezate_never_reads_the_key() {
    for line in [
        approver::KEY_CREATE_LINE,
        approver::KEY_CHECK_LINE,
        approver::KEY_RECHECK_LINE,
        approver::KEY_UNUSABLE_LINE,
        approver::KEY_NO_SSH_KEYGEN_LINE,
        approver::KEY_NO_OPENAT2_LINE,
    ] {
        assert!(!line.contains("never read"), "{line}");
        assert!(line.bytes().all(|b| (0x20..0x7f).contains(&b)), "{line}");
    }
    assert!(approver::KEY_CREATE_LINE.contains("does not read the private key"));
    assert!(approver::KEY_CHECK_LINE.contains("ssh-keygen reads it"));
}

#[test]
fn a_person_whose_primary_group_is_root_gets_no_key() {
    use crate::account::approver_refusal;
    let mut h = alice();
    h.gid = 0;
    assert_eq!(approver_refusal(&h), Some("root_group"));
}

#[test]
fn ssh_keygen_must_be_a_regular_file_of_a_root_directory() {
    // Only fixtures whose mode the test sets decide the result: each is
    // refused whoever runs the test (root or not), so no file of the host
    // does. The accepted modes are in program_mode_ok's own test.
    let dir = tmp("prog");
    let set = |p: &Path, mode: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    set(&dir, 0o755);
    let prog = dir.join("ssh-keygen");
    let at = |p: &Path| real::program_ok(p.to_str().unwrap());
    // Missing.
    assert!(!at(&prog));
    // Not executable.
    std::fs::write(&prog, "").unwrap();
    set(&prog, 0o644);
    assert!(!at(&prog));
    // Group may write it.
    set(&prog, 0o775);
    assert!(!at(&prog));
    // Not a regular file: the directory itself, and a link to the file.
    set(&prog, 0o755);
    assert!(!at(&dir));
    let link = dir.join("link");
    std::os::unix::fs::symlink(&prog, &link).unwrap();
    assert!(!at(&link));
    // Its directory writable by others.
    set(&dir, 0o777);
    assert!(!at(&prog));
    set(&dir, 0o755);
    // Not an absolute path.
    assert!(!real::program_ok("usr/bin/env"));
    // A directory that is not root's: refused, whatever is in it (only
    // meaningful when the test does not run as root).
    if std::fs::metadata(&dir).unwrap().uid() != 0 {
        assert!(!at(&prog));
    }
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(approver::FUSE_SUPER_MAGIC, 0x6573_5546);
}

// ------------------------------------------------ languages

mod languages {
    use crate::aistop::{self, AI_CODES};
    use crate::ctl::AiDetail;
    use crate::flow::End;
    use crate::texts::{self, shown, KEYED};
    use crate::{approver, last_lines};
    use pezate_i18n::Lang;

    const TRANSLATED: [Lang; 6] = [Lang::Zh, Lang::Fr, Lang::De, Lang::Es, Lang::Ja, Lang::Ko];

    /// Every line the launcher prints after the argv check, in English.
    fn english_lines() -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for (code, _) in AI_CODES {
            for status in [None, Some(401), Some(429), Some(503), Some(418)] {
                let d = AiDetail { code, status };
                if aistop::status_fits(aistop::known(code).unwrap().1, status) {
                    v.push(aistop::stopped_line(Some(d)));
                    v.push(aistop::reason(Some(d)));
                }
            }
        }
        v.push(aistop::stopped_line(None));
        let ends = [
            End::Stopped("no_key".into()),
            End::StoppedAfterRefusal("declined".into(), "ai_not_dumpable"),
            End::Refused("not_a_terminal"),
            End::AiRefused(None),
        ];
        for end in &ends {
            v.extend(last_lines::lines(end, true, &[]));
        }
        v.push(crate::MANUAL_LINE.to_string());
        for n in 2..=approver::KEY_TRIES {
            v.push(approver::key_retry_line(n));
        }
        for (_, english) in KEYED {
            if !english.contains('{') {
                v.push(english.to_string());
            }
        }
        v
    }

    /// The Japanese texts before ssh-keygen and of a refused API key are
    /// the decided ones, word for word.
    #[test]
    fn the_japanese_key_texts_are_the_decided_ones() {
        let ja = |l: &str| shown(Lang::Ja, l);
        assert_eq!(
            ja(approver::KEY_READY_PROMPT),
            "\u{307e}\u{3060}\u{30d1}\u{30b9}\u{30d5}\u{30ec}\u{30fc}\u{30ba}\u{3092}\u{5165}\u{529b}\u{3057}\u{306a}\u{3044}\u{3067}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}Enter \u{3092}\u{62bc}\u{3059}\u{3068} ssh-keygen \u{304c}\u{59cb}\u{307e}\u{308a}\u{3001}\u{30d1}\u{30b9}\u{30d5}\u{30ec}\u{30fc}\u{30ba}\u{3092} 3 \u{56de}\u{305f}\u{305a}\u{306d}\u{307e}\u{3059}\u{ff08}\u{9375}\u{3092}\u{4f5c}\u{308b}\u{3068}\u{304d}\u{306b} 2 \u{56de}\u{3001}\u{78ba}\u{304b}\u{3081}\u{308b}\u{3068}\u{304d}\u{306b} 1 \u{56de}\u{ff09}\u{3002}\u{5165}\u{529b}\u{3057}\u{3066}\u{3082} * \u{3082}\u{542b}\u{3081}\u{3066}\u{4f55}\u{3082}\u{8868}\u{793a}\u{3055}\u{308c}\u{307e}\u{305b}\u{3093}\u{304c}\u{3001}ssh-keygen \u{306f}\u{305d}\u{3046}\u{3044}\u{3046}\u{4f5c}\u{308a}\u{3067}\u{3001}\u{5165}\u{529b}\u{306f}\u{5c4a}\u{3044}\u{3066}\u{3044}\u{307e}\u{3059}\u{3002}ssh-keygen \u{3092}\u{59cb}\u{3081}\u{308b}\u{306b}\u{306f} Enter \u{3092}\u{62bc}\u{3057}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044} > "
        );
        // Each text right before ssh-keygen asks says that nothing
        // appears, as the English one does.
        let nothing = "\u{4f55}\u{3082}\u{8868}\u{793a}\u{3055}\u{308c}\u{307e}\u{305b}\u{3093}";
        for line in [
            approver::KEY_READY_PROMPT.to_string(),
            approver::KEY_RECHECK_LINE.to_string(),
            approver::KEY_CHECK_LINE.to_string(),
            approver::key_retry_line(2),
        ] {
            assert!(ja(&line).contains(nothing), "{line}");
        }
        let refused = aistop::reason(Some(AiDetail {
            code: "ai_unauthorized",
            status: Some(401),
        }));
        assert!(
            ja(&refused).ends_with(
                "\u{4f55}\u{3082}\u{66f8}\u{304d}\u{8fbc}\u{3093}\u{3067}\u{3044}\u{307e}\u{305b}\u{3093}\u{3002}\u{30ad}\u{30fc}\u{3092}\u{78ba}\u{304b}\u{3081}\u{3066}\u{3001}\u{3082}\u{3046}\u{4e00}\u{5ea6}\u{30bb}\u{30c3}\u{30c8}\u{30a2}\u{30c3}\u{30d7}\u{3092}\u{59cb}\u{3081}\u{3066}\u{304f}\u{3060}\u{3055}\u{3044}\u{3002}"
            ),
            "{}",
            ja(&refused)
        );
    }

    /// Each of the six tables has exactly the `root.` keys; placeholders,
    /// "AI>" and the paths and commands are checked as for the front.
    #[test]
    fn every_language_has_exactly_the_root_keys() {
        let errors = pezate_i18n::check_keyed("root.", KEYED, texts::VERBATIM);
        assert!(errors.is_empty(), "{errors:#?}");
    }

    /// The lines whose tables hold the English text in every language
    /// but Japanese: the two lines of the draw-only role's start, the
    /// texts before ssh-keygen asks for the passphrase and the reason
    /// of a refused API key (changed after the translations were made).
    fn english_but_ja() -> Vec<String> {
        let mut v: Vec<String> = [
            crate::draw::OPENING_LINE,
            crate::draw::FALLBACK_LINE,
            approver::KEY_PASSPHRASE_LINE,
            approver::KEY_READY_PROMPT,
            approver::KEY_READY_TYPED_PROMPT,
            approver::KEY_RECHECK_LINE,
            approver::KEY_CHECK_LINE,
        ]
        .map(String::from)
        .into();
        v.extend((2..=approver::KEY_TRIES).map(approver::key_retry_line));
        v.extend(["401", "403"].map(|n| texts::AI_UNAUTHORIZED.replace("{status}", n)));
        v
    }

    /// Every line, in each language, is translated (none is left in
    /// English, but [`english_but_ja`] outside Japanese), keeps its
    /// codes and statuses, and does not start with "AI>"; English and
    /// `other` are unchanged.
    #[test]
    fn every_line_after_the_argv_check_is_translated() {
        let lines = english_lines();
        for line in &lines {
            assert_eq!(&shown(Lang::En, line), line);
            assert_eq!(&shown(Lang::Other, line), line);
        }
        for lang in TRANSLATED {
            for line in &lines {
                let t = shown(lang, line);
                if lang != Lang::Ja && english_but_ja().contains(line) {
                    assert_eq!(&t, line, "{lang:?}: {line}");
                    continue;
                }
                assert_ne!(&t, line, "{lang:?}: {line}");
                assert!(!t.starts_with("AI>"), "{lang:?}: {t}");
                for word in line.split([' ', '(', ')', ';', ',']) {
                    let code = word.trim_end_matches('.');
                    let is_code = code.len() > 3
                        && code.contains('_')
                        && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
                    let is_status = code.len() == 3 && code.bytes().all(|b| b.is_ascii_digit());
                    if is_code || is_status {
                        assert!(t.contains(code), "{lang:?}: {code} not in {t}");
                    }
                }
            }
        }
    }

    /// The templates are the lines the code writes.
    #[test]
    fn templates_are_the_english_lines() {
        let d = |code, status| Some(AiDetail { code, status });
        assert_eq!(
            aistop::stopped_line(d("ai_timeout", None)),
            texts::AI_STOPPED
                .replace("{code}", "ai_timeout")
                .replace("{reason}", texts::AI_CONNECT)
        );
        assert_eq!(
            aistop::reason(d("ai_resolve_failed", None)),
            texts::AI_RESOLVE
        );
        assert_eq!(
            aistop::reason(d("ai_unauthorized", Some(401))),
            texts::AI_UNAUTHORIZED.replace("{status}", "401")
        );
        assert_eq!(
            aistop::reason(d("ai_rate_limited", Some(429))),
            texts::AI_RATE_LIMITED
        );
        assert_eq!(
            aistop::reason(d("ai_server_error", Some(503))),
            texts::AI_SERVER_ERROR.replace("{status}", "503")
        );
        assert_eq!(
            aistop::reason(d("ai_http_status", Some(418))),
            texts::AI_HTTP_STATUS.replace("{status}", "418")
        );
        assert_eq!(
            approver::key_retry_line(2),
            texts::KEY_RETRY.replace("{k}", "2").replace("{n}", "3")
        );
    }

    /// The language is the checked argv value only; anything else is
    /// English.
    #[test]
    fn the_language_is_the_closed_list() {
        for tag in crate::args::LANGS {
            assert_eq!(texts::lang_of(tag).tag(), *tag);
        }
        for bad in ["", "JA", "ja_JP.UTF-8", "jp", "en "] {
            assert_eq!(texts::lang_of(bad), Lang::En);
        }
    }

    /// The approval key step and the end, as the launcher shows them in
    /// Japanese (printed with `--nocapture`).
    #[test]
    fn the_japanese_root_lines() {
        for line in [
            approver::KEY_CREATE_LINE.to_string(),
            approver::KEY_PASSPHRASE_LINE.to_string(),
            approver::KEY_READY_PROMPT.to_string(),
            approver::KEY_READY_TYPED_PROMPT.to_string(),
            approver::KEY_RECHECK_LINE.to_string(),
        ]
        .into_iter()
        .chain(last_lines::lines(&End::Stopped("no_key".into()), true, &[]))
        {
            println!("{}", shown(Lang::Ja, &line));
        }
    }
}

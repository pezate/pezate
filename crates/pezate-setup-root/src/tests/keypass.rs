// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The approval key must have a passphrase: the launcher's order of
//! steps over the fake host, the helper's roles `keypass` and `keydrop`
//! over the fake credentials, and the real deletion, the real quiet
//! child and the real ssh-keygen on synthetic keys in a scratch
//! directory.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use super::{key_creds, key_home, launcher_of, os, tmp, Fake, FakeCreds, PUBKEY};
use crate::account::SetupUser;
use crate::approver::{self, ChildEnd, KeyDrop, KeyIds, KeyState, Passphrase};
use crate::flow::{run, End};
use crate::lower::{self, status, Role};
use crate::{exit_code, real, CHILD_PATH};

/// The texts the person sees, written out here so that a change of a
/// constant shows up as a failed test.
const RETRY_2: &str = "pezate setup: the key you just made has no passphrase, and pezate does \
     not accept an approval key without one, so the key was deleted. ssh-keygen asks again now \
     (try 2 of 3): type a passphrase that is not empty. Nothing appears while you type.";
const RETRY_3: &str = "pezate setup: the key you just made has no passphrase, and pezate does \
     not accept an approval key without one, so the key was deleted. ssh-keygen asks again now \
     (try 3 of 3): type a passphrase that is not empty. Nothing appears while you type.";
const STOP: &str = "pezate setup: the key you just made still has no passphrase after 3 tries, \
     so nothing was written. Run pezate again when you are ready to choose a passphrase.";
const EXISTING: &str = "pezate setup: your approval key ~/.config/pezate/approval_ed25519 has \
     no passphrase, and pezate does not use an approval key without one. Add a passphrase \
     with: ssh-keygen -p -f ~/.config/pezate/approval_ed25519 (ssh-keygen asks for it on your \
     terminal; pezate never reads it). Then run pezate again.";
const REQUIRED: &str = "Choose a passphrase for this key. You type it at every approval, and \
     pezate refuses an empty one. If you forget it, nobody can recover it: you then make a new \
     key and register it again (see \"2. Allow yourself to approve\" in the getting-started \
     guide).";

/// A synthetic security-key public key line (never a real one).
const SK_PUBKEY: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t";

/// The lines said after the key step's heading and its first paragraph
/// (which `tests::screen` pins; they start every key step), without the
/// empty lines between the paragraphs.
fn said(h: &Fake) -> Vec<&str> {
    let all: Vec<&str> = h
        .said
        .iter()
        .map(String::as_str)
        .filter(|l| !l.is_empty())
        .collect();
    match all.iter().position(|l| *l == approver::KEY_STEP_HEADING) {
        Some(at) => {
            assert_eq!(at, 1, "{all:?}");
            assert_eq!(all[0], approver::key_step_heading(), "{all:?}");
            all[2..].to_vec()
        }
        None => all,
    }
}

fn keys(h: &Fake) -> Vec<&str> {
    h.keys.iter().map(String::as_str).collect()
}

// ------------------------------------------------------------ the texts

#[test]
fn the_texts_are_the_decided_ones() {
    assert_eq!(approver::key_retry_line(2), RETRY_2);
    assert_eq!(approver::key_retry_line(3), RETRY_3);
    assert_eq!(approver::KEY_NO_PASSPHRASE_STOP_LINE, STOP);
    assert_eq!(approver::KEY_EXISTING_NO_PASSPHRASE_LINE, EXISTING);
    assert_eq!(approver::KEY_PASSPHRASE_LINE, REQUIRED);
    assert_eq!(approver::KEY_TRIES, 3);
    assert_eq!(approver::KEYPASS_TIMEOUT, Duration::from_secs(10));
    for line in [
        RETRY_2,
        RETRY_3,
        STOP,
        EXISTING,
        REQUIRED,
        approver::KEY_NOT_DELETED_LINE,
        approver::KEY_KIND_LINE,
        approver::KEY_OPEN_LINE,
    ] {
        assert!(line.bytes().all(|b| (0x20..0x7f).contains(&b)), "{line}");
    }
    // What happens when the passphrase is forgotten is said before
    // ssh-keygen asks for it.
    assert!(REQUIRED.contains("If you forget it, nobody can recover it"));
    // How to add one, with the command; the setup does not run it.
    assert!(EXISTING.contains("ssh-keygen -p -f ~/.config/pezate/approval_ed25519"));
    assert!(approver::KEY_NOT_DELETED_LINE.contains("could not be deleted; delete both files"));
    assert!(approver::KEY_KIND_LINE.contains("security key (sk-ssh-ed25519)"));
    assert!(approver::KEY_OPEN_LINE.contains("chmod 600 ~/.config/pezate/approval_ed25519"));
}

#[test]
fn the_two_codes_have_statuses_of_their_own() {
    assert_eq!(exit_code("approval_key_no_passphrase"), 36);
    assert_eq!(exit_code("approval_key_kind_not_supported"), 37);
    for (code, n) in crate::CODES {
        let ours = matches!(
            *code,
            "approval_key_no_passphrase" | "approval_key_kind_not_supported"
        );
        assert_eq!([36, 37].contains(n), ours, "{code}");
        // Not pezate-config-apply's: 1 to 19, 32, and 33 to 35.
        assert!(!(1..=19).contains(n) && !(32..=35).contains(n), "{code}");
    }
    assert_eq!(End::Refused("approval_key_no_passphrase").exit_code(), 36);
}

// ------------------------- the flow: the pause before ssh-keygen

/// The decided text, written out (no line end; the trailing space stays).
const READY: &str = "Do not type the passphrase yet. After you press Enter, ssh-keygen starts \
     and asks for it 3 times: twice to make the key and once to check it. Nothing appears while \
     you type, not even *; ssh-keygen works that way, and it does receive what you type. Press \
     Enter to start ssh-keygen > ";
/// The decided texts of the two ssh-keygen -y checks, written out.
const RECHECK: &str = "pezate setup: the key was made. To check it, ssh-keygen -y asks you for \
     the same passphrase once more. Nothing appears while you type.";
const CHECK: &str = "pezate setup: checking your approval key ~/.config/pezate/approval_ed25519 \
     with ssh-keygen -y as you (not as root); type its passphrase if ssh-keygen asks for it. \
     pezate does not read the private key (ssh-keygen reads it). Nothing appears while you \
     type.";

/// The count the pause says is the count of the passphrase questions
/// of a new key: ssh-keygen asks twice when it makes the key and once
/// when -y checks it. Every text right before ssh-keygen asks says
/// that nothing appears while the passphrase is typed.
#[test]
fn the_pause_says_how_often_ssh_keygen_asks_and_that_nothing_appears() {
    assert_eq!(approver::KEY_RECHECK_LINE, RECHECK);
    assert_eq!(approver::KEY_CHECK_LINE, CHECK);
    assert!(READY.starts_with("Do not type the passphrase yet."));
    assert!(READY.contains("3 times: twice to make the key and once to check it"));
    let mut h = Fake::new();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    // ssh-keygen without -y asks twice (the passphrase and its repeat),
    // ssh-keygen -y once.
    let asks: usize = keys(&h)
        .iter()
        .map(|k| match *k {
            "key_child 1000 Create" => 2,
            "key_child 1000 Check" => 1,
            _ => 0,
        })
        .sum();
    assert_eq!(asks, 3);
    for text in [
        READY,
        approver::KEY_READY_TYPED_PROMPT,
        RECHECK,
        CHECK,
        RETRY_2,
        RETRY_3,
    ] {
        assert!(
            text.contains("Nothing appears while you type")
                || text.contains("when ssh-keygen asks")
                || text.contains("after ssh-keygen asks for it"),
            "{text}"
        );
        assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)), "{text}");
    }
}

#[test]
fn the_pause_comes_after_the_lines_and_before_ssh_keygen() {
    assert_eq!(approver::KEY_READY_PROMPT, READY);
    assert!(READY.ends_with(" > "));
    assert!(READY.bytes().all(|b| (0x20..0x7f).contains(&b)));
    let mut h = Fake::new();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    // The prompt was shown once, after the two lines.
    assert_eq!(h.prompts, [READY]);
    assert_eq!(h.said[0], approver::key_step_heading());
    assert_eq!(h.said[1..3], ["", approver::KEY_STEP_HEADING]);
    assert_eq!(said(&h)[..2], [approver::KEY_CREATE_LINE, REQUIRED]);
    // Input dropped first, then the wait, and ssh-keygen only after it.
    let at = |w: &str| h.log.iter().position(|l| l == w).unwrap();
    assert!(at("restore") < at("flush"));
    assert_eq!(at("flush") + 1, at("ready"));
    assert_eq!(at("ready") + 1, at("key_child 1000 Create"));
}

#[test]
fn end_of_file_at_the_pause_cancels_before_ssh_keygen() {
    let mut h = Fake::new();
    h.ready = false;
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Stopped("cancelled".into()));
    assert_eq!(end.exit_code(), 29);
    assert!(h.keys.is_empty(), "{:?}", h.keys);
    assert!(!h.started("hand_off") && h.handed.is_none());
    assert_eq!(h.prompts, [READY]);
    // The prompt's line is ended before the stop line.
    assert_eq!(h.said.last().map(String::as_str), Some(""));
}

#[test]
fn ssh_keygen_asks_again_without_a_second_pause() {
    // The retries keep the screen and their line; the pause is once.
    let mut h = Fake::new();
    h.keypass = [Ok(Passphrase::Empty), Ok(Passphrase::Set)].into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(h.prompts.len(), 1);
    assert_eq!(h.log.iter().filter(|l| *l == "flush").count(), 1);
}

#[test]
fn an_existing_pair_gets_no_pause() {
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Both)].into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert!(h.prompts.is_empty());
}

#[test]
fn the_real_pause_reads_up_to_a_line_end() {
    use std::io::Write;
    use std::os::fd::AsFd;
    let far = Instant::now() + Duration::from_secs(5);
    // A line: goes on.
    let (r, w) = rustix::pipe::pipe().unwrap();
    std::fs::File::from(w).write_all(b"anything\n").unwrap();
    assert!(real::read_line_end(r.as_fd(), far));
    // End of file with no line end: stops.
    let (r, w) = rustix::pipe::pipe().unwrap();
    let mut w = std::fs::File::from(w);
    w.write_all(b"no end").unwrap();
    drop(w);
    assert!(!real::read_line_end(r.as_fd(), far));
    // Nothing comes: stops at the deadline.
    let (r, _w) = rustix::pipe::pipe().unwrap();
    assert!(!real::read_line_end(
        r.as_fd(),
        Instant::now() + Duration::from_millis(50)
    ));
}

// ---------------------------------------------- the flow: a new key (C6)

#[test]
fn a_new_key_without_a_passphrase_is_deleted_and_asked_again() {
    let mut h = Fake::new();
    h.keypass = [Ok(Passphrase::Empty), Ok(Passphrase::Set)].into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(
        keys(&h),
        [
            "key_child 1000 Create",
            "keypass 1000",
            // The device and inode both files had right after ssh-keygen.
            "keydrop 1000 8 42 8 43",
            "key_child 1000 Create",
            "keypass 1000",
            "key_child 1000 Check",
        ]
    );
    assert_eq!(
        said(&h),
        [
            approver::KEY_CREATE_LINE,
            REQUIRED,
            RETRY_2,
            approver::KEY_RECHECK_LINE,
        ]
    );
    // The second key, which has a passphrase, goes on to the writer.
    assert!(h.started("hand_off"));
    assert!(launcher_of(&h).contains(PUBKEY));
}

#[test]
fn the_second_empty_passphrase_gets_the_last_try() {
    let mut h = Fake::new();
    h.keypass = [
        Ok(Passphrase::Empty),
        Ok(Passphrase::Empty),
        Ok(Passphrase::Set),
    ]
    .into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(
        said(&h),
        [
            approver::KEY_CREATE_LINE,
            REQUIRED,
            RETRY_2,
            RETRY_3,
            approver::KEY_RECHECK_LINE,
        ]
    );
    assert_eq!(
        h.keys.iter().filter(|k| k.starts_with("keydrop")).count(),
        2
    );
    assert!(h.started("hand_off"));
}

#[test]
fn three_keys_without_a_passphrase_write_nothing() {
    let mut h = Fake::new();
    h.keypass = [Ok(Passphrase::Empty)].into();
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("approval_key_no_passphrase"));
    assert_eq!(end.exit_code(), 36);
    // Three keys made, each one checked and deleted; never a fourth,
    // and -y (which would ask for a passphrase) is not run.
    let round = [
        "key_child 1000 Create",
        "keypass 1000",
        "keydrop 1000 8 42 8 43",
    ];
    assert_eq!(keys(&h), [round, round, round].concat());
    assert_eq!(
        said(&h),
        [approver::KEY_CREATE_LINE, REQUIRED, RETRY_2, RETRY_3, STOP]
    );
    // Nothing reaches the writer.
    assert!(!h.started("hand_off"));
    assert_eq!(h.handed, None);
    assert_eq!(h.launcher, None);
}

#[test]
fn a_key_with_a_passphrase_goes_on() {
    // A new key: checked once, nothing deleted.
    let mut h = Fake::new();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(
        keys(&h),
        [
            "key_child 1000 Create",
            "keypass 1000",
            "key_child 1000 Check"
        ]
    );
    assert_eq!(
        said(&h),
        [
            approver::KEY_CREATE_LINE,
            REQUIRED,
            approver::KEY_RECHECK_LINE
        ]
    );
    assert!(launcher_of(&h).contains(PUBKEY));
    // An existing pair: checked early and again before -y.
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Both)].into();
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
    assert_eq!(
        keys(&h),
        ["keypass 1000", "keypass 1000", "key_child 1000 Check"]
    );
    assert_eq!(said(&h), [approver::KEY_CHECK_LINE]);
    assert!(launcher_of(&h).contains(PUBKEY));
}

#[test]
fn a_new_key_that_is_not_this_runs_is_not_deleted() {
    // The child found another file at one of the names: nothing was
    // deleted, ssh-keygen is not run again.
    let mut h = Fake::new();
    h.keypass = [Ok(Passphrase::Empty)].into();
    h.keydrop = [Ok(KeyDrop::NotOurs)].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_mismatch")
    );
    assert_eq!(h.said.last().unwrap(), approver::KEY_REPLACED_LINE);
    assert_eq!(
        keys(&h),
        [
            "key_child 1000 Create",
            "keypass 1000",
            "keydrop 1000 8 42 8 43"
        ]
    );
    assert!(!h.started("hand_off"));
}

#[test]
fn a_new_key_that_cannot_be_deleted_stops_the_setup() {
    let not_deleted = |h: &mut Fake| {
        assert_eq!(
            run(h, &os(&["en"])),
            End::Refused("approval_key_failed"),
            "{:?}",
            h.keys
        );
        assert_eq!(h.said.last().unwrap(), approver::KEY_NOT_DELETED_LINE);
        assert!(!h.started("hand_off"));
        assert_eq!(
            h.keys.iter().filter(|k| k.contains("Create")).count(),
            1,
            "ssh-keygen is not run again"
        );
    };
    // The child could not delete, did not end, or could not start.
    for answer in [Ok(KeyDrop::Failed), Err("approval_key_failed")] {
        let mut h = Fake::new();
        h.keypass = [Ok(Passphrase::Empty)].into();
        h.keydrop = [answer].into();
        not_deleted(&mut h);
    }
    // The child said it deleted them, but root still sees a file there.
    for state in [KeyState::Both, KeyState::PublicOnly, KeyState::PrivateOnly] {
        let mut h = Fake::new();
        h.keypass = [Ok(Passphrase::Empty)].into();
        h.key_states = [Ok(KeyState::Neither), Ok(KeyState::Neither), Ok(state)].into();
        not_deleted(&mut h);
    }
    let mut h = Fake::new();
    h.keypass = [Ok(Passphrase::Empty)].into();
    h.key_states = [Ok(KeyState::Neither), Ok(KeyState::Neither), Err(())].into();
    not_deleted(&mut h);
    // No public key was there right after ssh-keygen: there is no pair
    // of this run to name, so the child is not started at all.
    let mut h = Fake::new();
    h.keypass = [Ok(Passphrase::Empty)].into();
    h.pub_id = Err(());
    not_deleted(&mut h);
    assert!(!h.keys.iter().any(|k| k.starts_with("keydrop")));
    // A child left behind keeps its own code.
    let mut h = Fake::new();
    h.keypass = [Ok(Passphrase::Empty)].into();
    h.keydrop = [Err("setup_child_survived")].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("setup_child_survived")
    );
}

#[test]
fn a_passphrase_check_that_did_not_run_is_not_a_passphrase() {
    // A new key: nothing is deleted (the check told nothing), nothing is
    // handed off.
    let mut h = Fake::new();
    h.keypass = [Err("approval_key_failed")].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_failed")
    );
    assert_eq!(h.said.last().unwrap(), approver::KEY_FAILED_LINE);
    assert_eq!(keys(&h), ["key_child 1000 Create", "keypass 1000"]);
    assert!(!h.started("hand_off"));
    // An existing pair: stopped before any setup part starts.
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Both)].into();
    h.keypass = [Err("approval_key_failed")].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_failed")
    );
    assert_eq!(said(&h), [approver::KEY_FAILED_LINE]);
    assert!(!h.children() && !h.started("hand_off"));
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Both)].into();
    h.keypass = [Err("setup_child_survived")].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("setup_child_survived")
    );
    assert!(h.said.is_empty() && !h.children());
}

// ------------------------------------- the flow: an existing pair (C7)

#[test]
fn an_existing_key_without_a_passphrase_stops_before_any_part() {
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Both)].into();
    h.keypass = [Ok(Passphrase::Empty)].into();
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("approval_key_no_passphrase"));
    assert_eq!(end.exit_code(), 36);
    // The guidance, and nothing else.
    assert_eq!(said(&h), [EXISTING]);
    // No inspector, front or AI part; nothing asked, nothing handed off.
    assert!(!h.children() && !h.started("hand_off") && !h.started("save"));
    // The person's key is only looked at: no deletion, no ssh-keygen
    // that makes or changes a key.
    assert_eq!(keys(&h), ["keypass 1000"]);
}

#[test]
fn an_existing_key_replaced_after_the_early_look_is_stopped_too() {
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Both)].into();
    h.keypass = [Ok(Passphrase::Set), Ok(Passphrase::Empty)].into();
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_no_passphrase")
    );
    assert!(h.children(), "the early look passed");
    assert_eq!(said(&h), [EXISTING]);
    // -y is not run on it, nothing is deleted, nothing handed off.
    assert_eq!(keys(&h), ["keypass 1000", "keypass 1000"]);
    assert!(!h.started("hand_off"));
    assert_eq!(h.handed, None);
}

#[test]
fn an_existing_key_open_to_group_or_others_is_refused_untouched() {
    for (closed, line) in [
        (Ok(false), approver::KEY_OPEN_LINE),
        (Err(()), approver::KEY_UNUSABLE_LINE),
    ] {
        let mut h = Fake::new();
        h.key_states = [Ok(KeyState::Both)].into();
        h.key_closed = closed;
        assert_eq!(
            run(&mut h, &os(&["en"])),
            End::Refused("approval_key_unusable")
        );
        assert_eq!(said(&h), [line]);
        // ssh-keygen is not even asked.
        assert!(h.keys.is_empty() && !h.children());
    }
    // A new key is ssh-keygen's own file: its mode is not asked for.
    let mut h = Fake::new();
    h.key_closed = Err(());
    assert_eq!(run(&mut h, &os(&["en"])), End::Refused("handoff_failed"));
}

// ------------------------------------------- the flow: a security key

#[test]
fn a_security_key_is_refused() {
    let sk = format!("{SK_PUBKEY} synthetic\n").into_bytes();
    assert!(approver::pubkey_line(&sk).is_some_and(|l| approver::is_security_key(&l)));
    assert!(!approver::is_security_key(PUBKEY));
    // A pair that is already there: stopped before any setup part.
    let mut h = Fake::new();
    h.key_states = [Ok(KeyState::Both)].into();
    h.user_pub = Ok(sk.clone());
    h.key_child = Ok(Some(sk.clone()));
    let end = run(&mut h, &os(&["en"]));
    assert_eq!(end, End::Refused("approval_key_kind_not_supported"));
    assert_eq!(end.exit_code(), 37);
    assert_eq!(said(&h), [approver::KEY_KIND_LINE]);
    assert!(!h.children() && !h.started("hand_off"));
    assert!(!h.keys.iter().any(|k| k.starts_with("key_child")));
    // A security key put at the place of the new key meanwhile: refused
    // in the key step, where the public key is read.
    let mut h = Fake::new();
    h.user_pub = Ok(sk.clone());
    h.key_child = Ok(Some(sk));
    assert_eq!(
        run(&mut h, &os(&["en"])),
        End::Refused("approval_key_kind_not_supported")
    );
    assert_eq!(h.said.last().unwrap(), approver::KEY_KIND_LINE);
    assert!(!h.started("hand_off"));
    assert_eq!(h.launcher, None);
}

// ------------------------------------------- how the check's end is read

#[test]
fn only_exit_status_0_means_no_passphrase() {
    use approver::keypass_result as r;
    assert_eq!(r(ChildEnd::Exited(0)), Ok(Passphrase::Empty));
    // ssh-keygen's other ends: a passphrase, or a key that cannot be
    // read, which -y tells next.
    for n in [1, 5, 127, 255] {
        assert_eq!(r(ChildEnd::Exited(n)), Ok(Passphrase::Set), "{n}");
    }
    // The helper's own ends before the exec, and a check that did not
    // end: not a passphrase.
    for n in [status::USAGE, status::REFUSED, status::EXEC_FAILED] {
        assert_eq!(r(ChildEnd::Exited(u32::from(n))), Err(()), "{n}");
    }
    for end in [
        ChildEnd::Signalled,
        ChildEnd::TimedOut,
        ChildEnd::NotStarted,
    ] {
        assert_eq!(r(end), Err(()), "{end:?}");
    }
    use approver::keydrop_result as d;
    assert_eq!(d(ChildEnd::Exited(0)), KeyDrop::Done);
    assert_eq!(d(ChildEnd::Exited(5)), KeyDrop::NotOurs);
    for end in [
        ChildEnd::Exited(1),
        ChildEnd::Exited(3),
        ChildEnd::Exited(6),
        ChildEnd::Exited(255),
        ChildEnd::Signalled,
        ChildEnd::TimedOut,
        ChildEnd::NotStarted,
    ] {
        assert_eq!(d(end), KeyDrop::Failed, "{end:?}");
    }
    assert_eq!(
        (status::DROPPED, status::NOT_OURS, status::NOT_DROPPED),
        (0, 5, 6)
    );
}

// --------------------------------------------- the helper: keypass (C7)

#[test]
fn the_check_gets_fixed_arguments_and_only_the_empty_passphrase() {
    let (_, private) = approver::key_paths("/home/alice");
    assert_eq!(
        approver::keypass_args(&private),
        [
            "-y",
            "-P",
            "",
            "-f",
            "/home/alice/.config/pezate/approval_ed25519"
        ]
    );
    // No -N anywhere, and -P only with the empty string.
    for args in [
        approver::keygen_args(&private).to_vec(),
        approver::keycheck_args(&private).to_vec(),
        approver::keypass_args(&private).to_vec(),
    ] {
        assert!(!args.iter().any(|a| a.starts_with("-N")));
        for (i, a) in args.iter().enumerate() {
            if a.starts_with("-P") {
                assert_eq!((*a, args[i + 1]), ("-P", ""));
            }
        }
    }
}

#[test]
fn the_check_runs_as_the_person_with_no_terminal_and_path_alone() {
    let mut c = key_creds(1000);
    let st = lower::main(&mut c, &os(&["keypass"]), Some("xterm"));
    assert_eq!(st, status::EXEC_FAILED, "the fake exec returns");
    assert_eq!(
        c.log,
        [
            // All four uids and gids the person's, no group, no
            // capability, root not to be regained.
            "ids",
            "regain",
            // A session of its own: no controlling terminal.
            "setsid",
            "nnp",
            "core",
            "dumpable",
            "pdeathsig",
            "parent",
            "fds",
            "chdir",
            // No shell; the empty argument after -P shows as two spaces.
            // PATH is the whole environment: no SSH_AUTH_SOCK,
            // SSH_ASKPASS, SSH_ASKPASS_REQUIRE, DISPLAY, WAYLAND_DISPLAY,
            // and no TERM.
            &format!(
                "exec /usr/bin/ssh-keygen [-y -P  -f \
                 /home/alice/.config/pezate/approval_ed25519] PATH={CHILD_PATH}"
            ),
        ]
    );
    assert!(!c
        .log
        .iter()
        .any(|l| l.starts_with("mkdir") || l.starts_with("drop")));
    // The roles that ask the person keep the terminal.
    for role in ["keygen", "keycheck"] {
        let mut c = key_creds(1000);
        lower::main(&mut c, &os(&[role]), None);
        assert!(!c.log.iter().any(|l| l == "setsid"), "{role}");
    }
    assert!(Role::KeyPass.as_person() && Role::KeyPass.quiet());
    assert!(Role::KeyDrop.as_person() && Role::KeyDrop.quiet());
    assert!(!Role::KeyGen.quiet() && !Role::KeyCheck.quiet());
    let p = crate::Paths::production();
    assert_eq!(Role::KeyPass.program(&p), Some("/usr/bin/ssh-keygen"));
    assert_eq!(Role::KeyDrop.program(&p), None);
}

/// A change made to the credentials of a key child, for one case.
type Change = Box<dyn Fn(&mut FakeCreds)>;

#[test]
fn the_quiet_roles_refuse_anyone_but_the_person() {
    let cases: Vec<(&str, Change)> = vec![
        ("setup user", Box::new(|c| *c = key_creds(991))),
        ("root", Box::new(|c| *c = key_creds(0))),
        ("no such uid", Box::new(|c| *c = key_creds(1234))),
        (
            "saved uid root",
            Box::new(|c| c.ids.uids = [1000, 1000, 0, 1000]),
        ),
        ("groups", Box::new(|c| c.ids.groups = 1)),
        ("gid", Box::new(|c| c.ids.gids = [27; 4])),
        ("cap", Box::new(|c| c.ids.caps = [1, 0, 0])),
        ("regain", Box::new(|c| c.regain = true)),
        ("setsid", Box::new(|c| c.fail = Some("setsid"))),
        ("nnp", Box::new(|c| c.fail = Some("nnp"))),
        ("fds", Box::new(|c| c.fds = vec![5])),
        ("parent", Box::new(|c| c.parent_uids = [1000; 4])),
        ("parent died", Box::new(|c| c.parent = (4242, 1))),
    ];
    for (why, f) in cases {
        for argv in [&["keypass"][..], &["keydrop", "8", "42", "8", "43"][..]] {
            let mut c = key_creds(1000);
            f(&mut c);
            assert_eq!(
                lower::main(&mut c, &os(argv), None),
                status::REFUSED,
                "{why} {argv:?}"
            );
            assert!(
                !c.log
                    .iter()
                    .any(|l| l.starts_with("exec") || l.starts_with("drop")),
                "{why} {argv:?}"
            );
        }
    }
}

// ------------------------------------------------- the helper: keydrop

#[test]
fn the_deletion_runs_as_the_person_and_executes_nothing() {
    for (answer, want) in [
        (KeyDrop::Done, status::DROPPED),
        (KeyDrop::NotOurs, status::NOT_OURS),
        (KeyDrop::Failed, status::NOT_DROPPED),
    ] {
        let mut c = key_creds(1000);
        c.drop = answer;
        let st = lower::main(&mut c, &os(&["keydrop", "8", "42", "8", "43"]), None);
        assert_eq!(st, want, "{answer:?}");
        assert_eq!(
            c.log,
            [
                "ids",
                "regain",
                "setsid",
                "nnp",
                "core",
                "dumpable",
                "pdeathsig",
                "parent",
                "fds",
                "chdir",
                // The home of the person's passwd line, their uid, and
                // the numbers the launcher gave.
                "drop /home/alice 1000 8 42 8 43",
            ]
        );
    }
    let ids = KeyIds {
        private: (2049, 18_446_744_073_709_551_615),
        public: (0, 7),
    };
    let args = lower::drop_args(ids);
    assert_eq!(args, ["2049", "18446744073709551615", "0", "7"]);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    assert_eq!(lower::drop_ids(&os(&args)), Some(ids));
}

#[test]
fn the_helpers_argv_is_a_closed_list() {
    let bad: [&[&str]; 14] = [
        &["keydrop"],
        &["keydrop", "8", "42", "8"],
        &["keydrop", "8", "42", "8", "43", "1"],
        &["keydrop", "8", "42", "8", "-43"],
        &["keydrop", "+8", "42", "8", "43"],
        &["keydrop", "08", "42", "8", "43"],
        &["keydrop", "8", "4x", "8", "43"],
        &["keydrop", "8", "", "8", "43"],
        &["keydrop", "8", " 42", "8", "43"],
        // One more than u64 holds.
        &["keydrop", "8", "18446744073709551616", "8", "43"],
        &["keydrop", "8", "42", "8", "/home/alice"],
        &["keypass", "x"],
        &["keypass", "8", "42", "8", "43"],
        &["keygen", "8", "42", "8", "43"],
    ];
    for argv in bad {
        let mut c = key_creds(1000);
        assert_eq!(
            lower::main(&mut c, &os(argv), None),
            status::USAGE,
            "{argv:?}"
        );
        assert!(c.log.is_empty(), "{argv:?}");
    }
    assert_eq!(Role::parse("keypass"), Some(Role::KeyPass));
    assert_eq!(Role::parse("keydrop"), Some(Role::KeyDrop));
    assert_eq!(Role::parse("keydrop 1 2 3 4"), None);
}

// ------------------------- the real deletion: only this run's own files

/// A synthetic text in the place of a private key (never a real one).
const NOT_A_KEY: &str = "pezate-test-not-a-real-private-key";

struct Pair {
    home: PathBuf,
    uid: u32,
    private: PathBuf,
    public: PathBuf,
}

impl Pair {
    fn new() -> Pair {
        let (home, uid) = key_home();
        real::make_key_dir(home.to_str().unwrap(), uid).unwrap();
        let dir = home.join(".config/pezate");
        let (private, public) = (
            dir.join("approval_ed25519"),
            dir.join("approval_ed25519.pub"),
        );
        std::fs::write(&private, NOT_A_KEY).unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&public, format!("{PUBKEY} pezate-approval\n")).unwrap();
        Pair {
            home,
            uid,
            private,
            public,
        }
    }
    fn home(&self) -> &str {
        self.home.to_str().unwrap()
    }
    /// What the launcher takes right after ssh-keygen ended.
    fn ids(&self) -> KeyIds {
        KeyIds {
            private: real::private_key_id(self.home(), self.uid).unwrap(),
            public: real::public_key_id(self.home(), self.uid).unwrap(),
        }
    }
    fn drop_with(&self, ids: KeyIds) -> KeyDrop {
        real::drop_key(self.home(), self.uid, ids)
    }
    fn both_there(&self) -> bool {
        self.private.exists() && self.public.exists()
    }
}

impl Drop for Pair {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn ino(p: &Path) -> u64 {
    std::fs::symlink_metadata(p).unwrap().ino()
}

#[test]
fn the_real_deletion_removes_the_pair_this_run_made() {
    let p = Pair::new();
    let beside = p.private.with_file_name("other-file");
    std::fs::write(&beside, "kept").unwrap();
    assert_eq!(p.drop_with(p.ids()), KeyDrop::Done);
    assert!(!p.private.exists() && !p.public.exists());
    // Nothing else in the directory, and the directory itself, is
    // touched.
    assert_eq!(std::fs::read_to_string(&beside).unwrap(), "kept");
    assert_eq!(real::key_state(p.home(), p.uid), Ok(KeyState::Neither));
    // Gone already: nothing of this run is there to delete.
    let ids = KeyIds {
        private: (1, 1),
        public: (1, 2),
    };
    assert_eq!(p.drop_with(ids), KeyDrop::NotOurs);
}

#[test]
fn the_real_deletion_leaves_any_other_file_alone() {
    // Other numbers than the files have: nothing is deleted.
    let p = Pair::new();
    let ids = p.ids();
    let (private_ino, public_ino) = (ino(&p.private), ino(&p.public));
    for wrong in [
        KeyIds {
            private: (ids.private.0, ids.private.1 + 1),
            ..ids
        },
        KeyIds {
            private: (ids.private.0 + 1, ids.private.1),
            ..ids
        },
        KeyIds {
            public: (ids.public.0, ids.public.1 + 1),
            ..ids
        },
        // The two swapped.
        KeyIds {
            private: ids.public,
            public: ids.private,
        },
    ] {
        assert_eq!(p.drop_with(wrong), KeyDrop::NotOurs, "{wrong:?}");
        assert!(p.both_there());
    }
    assert_eq!((ino(&p.private), ino(&p.public)), (private_ino, public_ino));
    assert_eq!(std::fs::read_to_string(&p.private).unwrap(), NOT_A_KEY);

    // The private key replaced by another file after the launcher took
    // the numbers (the same path, the same content): not deleted, and
    // the public key is left too.
    let p = Pair::new();
    let ids = p.ids();
    let other = p.private.with_file_name("other");
    std::fs::write(&other, NOT_A_KEY).unwrap();
    std::fs::rename(&other, &p.private).unwrap();
    assert_eq!(p.drop_with(ids), KeyDrop::NotOurs);
    assert!(p.both_there());

    // The public key replaced: the private key is not deleted either.
    let p = Pair::new();
    let ids = p.ids();
    let other = p.public.with_file_name("other");
    std::fs::write(&other, format!("{PUBKEY} another\n")).unwrap();
    std::fs::rename(&other, &p.public).unwrap();
    assert_eq!(p.drop_with(ids), KeyDrop::NotOurs);
    assert!(p.both_there());

    // A link at the private key's name, to this run's own file moved
    // aside: the name is not the file, so nothing is deleted through it.
    let p = Pair::new();
    let ids = p.ids();
    let aside = p.private.with_file_name("aside");
    std::fs::rename(&p.private, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &p.private).unwrap();
    assert_eq!(p.drop_with(ids), KeyDrop::NotOurs);
    assert!(aside.exists() && p.public.exists());
    assert!(std::fs::symlink_metadata(&p.private).unwrap().is_symlink());

    // One of the two missing: the other is left.
    let p = Pair::new();
    let ids = p.ids();
    std::fs::remove_file(&p.public).unwrap();
    assert_eq!(p.drop_with(ids), KeyDrop::NotOurs);
    assert!(p.private.exists());

    // Another owner than the caller names, or no key directory: nothing.
    let p = Pair::new();
    let ids = p.ids();
    assert_eq!(real::drop_key(p.home(), p.uid + 1, ids), KeyDrop::Failed);
    assert!(p.both_there());
    let (empty, uid) = key_home();
    assert_eq!(
        real::drop_key(empty.to_str().unwrap(), uid, ids),
        KeyDrop::Failed
    );
    std::fs::remove_dir_all(&empty).unwrap();
}

#[test]
fn the_real_deletion_says_when_the_key_has_another_name_left() {
    // A second link to the private key: its name here goes, but the key
    // is still on the disk, so the answer is not "deleted".
    let p = Pair::new();
    let ids = p.ids();
    let link = p.private.with_file_name("second-name");
    std::fs::hard_link(&p.private, &link).unwrap();
    assert_eq!(p.drop_with(ids), KeyDrop::Failed);
    assert!(link.exists());
    // It stopped there: the public key was not deleted after it.
    assert!(p.public.exists());
}

#[test]
fn the_real_key_file_looks_do_not_open_the_key() {
    let p = Pair::new();
    assert_eq!(real::private_key_closed(p.home(), p.uid), Ok(true));
    for (mode, closed) in [
        (0o400, true),
        (0o640, false),
        (0o604, false),
        (0o660, false),
    ] {
        std::fs::set_permissions(&p.private, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            real::private_key_closed(p.home(), p.uid),
            Ok(closed),
            "{mode:o}"
        );
    }
    // Mode 0: nothing could read it, and it is still looked at.
    std::fs::set_permissions(&p.private, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(real::private_key_closed(p.home(), p.uid), Ok(true));
    assert!(real::private_key_closed(p.home(), p.uid + 1).is_err());
    let public = real::public_key_id(p.home(), p.uid).unwrap();
    assert_eq!(public.1, ino(&p.public));
    assert_ne!(Ok(public), real::private_key_id(p.home(), p.uid));
    // A link is not a key file.
    std::fs::remove_file(&p.public).unwrap();
    std::os::unix::fs::symlink(&p.private, &p.public).unwrap();
    assert!(real::public_key_id(p.home(), p.uid).is_err());
    std::fs::remove_file(&p.private).unwrap();
    assert!(real::private_key_closed(p.home(), p.uid).is_err());
}

// ---------------------------------------------- the real quiet child

/// A stand-in for `pezate-setup-lower` in `dir`: it records its argv,
/// the environment it was started with, its fd 0 to 2 and its directory
/// in `dir/seen`, then does `then`.
fn fake_lower(dir: &Path, then: &str) -> String {
    let prog = dir.join("fake-lower");
    let seen = dir.join("seen");
    let seen = seen.to_str().unwrap();
    assert!(!seen.contains('\''));
    let text = format!(
        "#!/bin/sh\n\
         f0=$(readlink /proc/$$/fd/0)\n\
         f1=$(readlink /proc/$$/fd/1)\n\
         f2=$(readlink /proc/$$/fd/2)\n\
         {{\n\
         for a in \"$@\"; do printf 'arg=%s\\n' \"$a\"; done\n\
         tr '\\0' '\\n' < /proc/$$/environ | sed 's/^/env=/'\n\
         printf 'fd0=%s\\nfd1=%s\\nfd2=%s\\n' \"$f0\" \"$f1\" \"$f2\"\n\
         printf 'cwd=%s\\n' \"$(readlink /proc/$$/cwd)\"\n\
         printf 'uid=%s gid=%s\\n' \"$(id -u)\" \"$(id -g)\"\n\
         }} > '{seen}'\n\
         {then}\n"
    );
    std::fs::write(&prog, text).unwrap();
    std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o755)).unwrap();
    prog.to_str().unwrap().to_string()
}

/// The test's own uid and gid (the launcher gives the person's; a test
/// cannot become someone else).
fn me(dir: &Path) -> SetupUser {
    let m = std::fs::metadata(dir).unwrap();
    SetupUser {
        uid: m.uid(),
        gid: m.gid(),
    }
}

/// [`real::run_quiet`], started again when another test thread held the
/// new script open for writing at the fork (`ETXTBSY`).
fn quiet(prog: &str, role: Role, extra: &[String], who: SetupUser, wait: Duration) -> ChildEnd {
    for _ in 0..50 {
        match real::run_quiet(prog, role, extra, who, wait) {
            ChildEnd::NotStarted => std::thread::sleep(Duration::from_millis(20)),
            end => return end,
        }
    }
    ChildEnd::NotStarted
}

#[test]
fn the_quiet_child_gets_null_descriptors_path_alone_and_its_fixed_argv() {
    let d = tmp("quiet");
    let who = me(&d);
    let long = Duration::from_secs(60);
    let prog = fake_lower(&d, "exit 255");
    assert_eq!(
        quiet(&prog, Role::KeyPass, &[], who, long),
        ChildEnd::Exited(255)
    );
    let seen = std::fs::read_to_string(d.join("seen")).unwrap();
    let lines: Vec<&str> = seen.lines().collect();
    assert_eq!(
        lines,
        [
            "arg=keypass",
            &format!("env=PATH={CHILD_PATH}"),
            "fd0=/dev/null",
            "fd1=/dev/null",
            "fd2=/dev/null",
            "cwd=/",
            &format!("uid={} gid={}", who.uid, who.gid),
        ],
        "{seen}"
    );
    // The deletion's numbers follow its role, each its own argument.
    let ids = KeyIds {
        private: (8, 42),
        public: (8, 43),
    };
    let prog = fake_lower(&d, "exit 5");
    assert_eq!(
        quiet(&prog, Role::KeyDrop, &lower::drop_args(ids), who, long),
        ChildEnd::Exited(5)
    );
    let seen = std::fs::read_to_string(d.join("seen")).unwrap();
    assert!(
        seen.starts_with("arg=keydrop\narg=8\narg=42\narg=8\narg=43\nenv=PATH="),
        "{seen}"
    );
    // Status 0 and an end by a signal are told apart.
    let prog = fake_lower(&d, "exit 0");
    assert_eq!(
        quiet(&prog, Role::KeyPass, &[], who, long),
        ChildEnd::Exited(0)
    );
    let prog = fake_lower(&d, "kill -TERM $$");
    assert_eq!(
        quiet(&prog, Role::KeyPass, &[], who, long),
        ChildEnd::Signalled
    );
    // A program that is not there.
    let none = d.join("none");
    assert_eq!(
        real::run_quiet(none.to_str().unwrap(), Role::KeyPass, &[], who, long),
        ChildEnd::NotStarted
    );
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn the_quiet_child_is_killed_when_the_wait_runs_out() {
    let d = tmp("quiet-slow");
    let who = me(&d);
    let prog = fake_lower(&d, "exec sleep 600");
    let start = Instant::now();
    let end = quiet(&prog, Role::KeyPass, &[], who, Duration::from_millis(300));
    assert_eq!(end, ChildEnd::TimedOut);
    assert!(start.elapsed() < Duration::from_secs(60));
    assert_eq!(approver::keypass_result(end), Err(()));
    std::fs::remove_dir_all(&d).unwrap();
}

// -------------------------------------------------- the real ssh-keygen

/// The real `ssh-keygen`, or `None` (then skipped, unless
/// `PEZATE_REQUIRE_SSH_KEYGEN` is set).
fn real_ssh_keygen() -> Option<&'static str> {
    const P: &str = "/usr/bin/ssh-keygen";
    if Path::new(P).exists() {
        return Some(P);
    }
    if std::env::var_os("PEZATE_REQUIRE_SSH_KEYGEN").is_some() {
        panic!("ssh-keygen is required (PEZATE_REQUIRE_SSH_KEYGEN is set)");
    }
    eprintln!("skipped: ssh-keygen not found");
    None
}

/// The passphrase of the synthetic key: a test value only. The setup
/// never puts a passphrase on a command line.
const TEST_PASSPHRASE: &str = "synthetic-test-pp";

/// A synthetic ed25519 key at `dir/name`, with `passphrase`.
fn synthetic_key(prog: &str, dir: &Path, name: &str, passphrase: &str) -> PathBuf {
    let p = dir.join(name);
    let st = Command::new(prog)
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            passphrase,
            "-C",
            "synthetic-test",
            "-f",
        ])
        .arg(&p)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(st.success());
    p
}

/// What the `keypass` child executes, for `key`: the fixed arguments,
/// `PATH` alone, fd 0 to 2 on `/dev/null`.
fn real_keypass(prog: &str, key: &Path) -> Result<Passphrase, ()> {
    let st = Command::new(prog)
        .args(approver::keypass_args(key.to_str().unwrap()))
        .env_clear()
        .env("PATH", CHILD_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    let end = st
        .code()
        .and_then(|n| u32::try_from(n).ok())
        .map_or(ChildEnd::Signalled, ChildEnd::Exited);
    approver::keypass_result(end)
}

#[test]
fn the_real_ssh_keygen_tells_a_key_without_a_passphrase() {
    let Some(prog) = real_ssh_keygen() else {
        return;
    };
    let d = tmp("real-keygen");
    let nopass = synthetic_key(prog, &d, "nopass", "");
    let withpass = synthetic_key(prog, &d, "withpass", TEST_PASSPHRASE);
    assert_eq!(real_keypass(prog, &nopass), Ok(Passphrase::Empty));
    assert_eq!(real_keypass(prog, &withpass), Ok(Passphrase::Set));
    // A file that is not there is not told apart here: -y, which runs
    // next and asks, fails on it.
    assert_eq!(real_keypass(prog, &d.join("none")), Ok(Passphrase::Set));
    std::fs::remove_dir_all(&d).unwrap();
}

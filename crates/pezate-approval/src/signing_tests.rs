// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! When a signing run is started again, and when it is not.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

const KEY: &[u8] = b"/home/alice/.config/pezate/approval_ed25519";

fn wrong_line(key: &[u8], end: &[u8]) -> Vec<u8> {
    [WRONG_PASSPHRASE_HEAD, key, WRONG_PASSPHRASE_TAIL, end].concat()
}

fn wrong() -> Attempt {
    Attempt::Exited {
        code: 255,
        stderr: wrong_line(KEY, b"\r\n"),
    }
}

/// Run [`sign_with_retries`] over `ends`; the result, how many runs were
/// made and the lines shown.
fn run(terminal: bool, ends: Vec<Attempt>) -> (Result<Vec<u8>, u32>, usize, Vec<String>) {
    let mut ends = ends.into_iter();
    let mut runs = 0;
    let mut said = Vec::new();
    let r = sign_with_retries(
        KEY,
        terminal,
        &mut || {
            runs += 1;
            ends.next().expect("one run too many")
        },
        &mut |l| {
            said.push(l.to_string());
            true
        },
    );
    (r, runs, said)
}

#[test]
fn the_line_is_the_fixed_text_with_the_run_about_to_be_made() {
    assert_eq!(SIGN_ATTEMPTS, 3);
    assert_eq!(
        retry_line(2),
        "The passphrase did not unlock the approval key. Try again (2 of 3):"
    );
    assert_eq!(
        retry_line(3),
        "The passphrase did not unlock the approval key. Try again (3 of 3):"
    );
}

#[test]
fn only_the_exact_line_with_this_key_is_a_wrong_passphrase() {
    assert_eq!(
        wrong_line(b"/k/id", b"\n"),
        b"Load key \"/k/id\": incorrect passphrase supplied to decrypt private key\n"
    );
    for end in [&b"\r\n"[..], b"\n"] {
        assert!(wrong_passphrase(KEY, 255, &wrong_line(KEY, end)));
        assert!(wrong_passphrase(KEY, 1, &wrong_line(KEY, end)));
        // Exit status 0 is never a wrong passphrase.
        assert!(!wrong_passphrase(KEY, 0, &wrong_line(KEY, end)));
    }
    let exact = wrong_line(KEY, b"\n");
    let not: Vec<Vec<u8>> = vec![
        Vec::new(),
        b"\n".to_vec(),
        // No line end, two line ends, another line end.
        wrong_line(KEY, b""),
        wrong_line(KEY, b"\n\n"),
        wrong_line(KEY, b"\r"),
        wrong_line(KEY, b"\r\r\n"),
        // Another key.
        wrong_line(b"/home/alice/.ssh/id_ed25519", b"\n"),
        wrong_line(b"", b"\n"),
        // The prompt in front of it: ssh-keygen had no terminal.
        [&b"Enter passphrase: "[..], &exact].concat(),
        // A line before it or after it.
        [&b"WARNING: UNPROTECTED PRIVATE KEY FILE!\n"[..], &exact].concat(),
        [&exact[..], b"Signing failed\n"].concat(),
        [&exact[..], &exact].concat(),
        // Other failures of ssh-keygen.
        b"Couldn't load public key /k/id: No such file or directory\r\n".to_vec(),
        b"incorrect passphrase supplied to decrypt private key\n".to_vec(),
        // Other case, other spacing.
        exact.to_ascii_uppercase(),
        [&b" "[..], &exact].concat(),
    ];
    for s in not {
        assert!(
            !wrong_passphrase(KEY, 255, &s),
            "{}",
            String::from_utf8_lossy(&s)
        );
    }
}

#[test]
fn a_signature_at_the_first_run_shows_nothing() {
    let (r, runs, said) = run(true, vec![Attempt::Signed(b"sig".to_vec())]);
    assert_eq!(r, Ok(b"sig".to_vec()));
    assert_eq!(runs, 1);
    assert!(said.is_empty());
}

#[test]
fn wrong_passphrases_are_asked_again_up_to_three_runs() {
    let (r, runs, said) = run(true, vec![wrong(), Attempt::Signed(b"sig".to_vec())]);
    assert_eq!(r, Ok(b"sig".to_vec()));
    assert_eq!(runs, 2);
    assert_eq!(said, [retry_line(2)]);

    let (r, runs, said) = run(
        true,
        vec![wrong(), wrong(), Attempt::Signed(b"sig".to_vec())],
    );
    assert_eq!(r, Ok(b"sig".to_vec()));
    assert_eq!(runs, 3);
    assert_eq!(said, [retry_line(2), retry_line(3)]);

    // The third wrong passphrase ends it; there is no fourth run and no
    // third line. What the third run wrote is shown, once; what the
    // first two wrote is not.
    let (r, runs, said) = run(true, vec![wrong(), wrong(), wrong()]);
    assert_eq!(r, Err(3));
    assert_eq!(runs, 3);
    let last = format!(
        "ssh-keygen said:\n{}",
        String::from_utf8(wrong_line(KEY, b"")).unwrap()
    );
    assert_eq!(said, [retry_line(2), retry_line(3), last]);
}

#[test]
fn any_other_end_is_not_run_again() {
    let others = [
        Attempt::Stopped,
        Attempt::Exited {
            code: 255,
            stderr: Vec::new(),
        },
        Attempt::Exited {
            code: 255,
            stderr: b"Couldn't load public key /k/id: No such file or directory\r\n".to_vec(),
        },
        Attempt::Exited {
            code: 255,
            stderr: wrong_line(b"/another/key", b"\r\n"),
        },
        Attempt::Exited {
            code: 0,
            stderr: wrong_line(KEY, b"\r\n"),
        },
    ];
    for other in others {
        // What the run that ended it wrote is shown once, when it exited
        // and wrote something.
        let last: Vec<String> = match &other {
            Attempt::Exited { stderr, .. } => said_text(stderr).into_iter().collect(),
            _ => Vec::new(),
        };
        let (r, runs, said) = run(true, vec![other.clone()]);
        assert_eq!(r, Err(1), "{other:?}");
        assert_eq!(runs, 1);
        assert_eq!(said, last, "{other:?}");
        // Nor after a wrong passphrase, whose own line is not shown.
        let (r, runs, said) = run(true, vec![wrong(), other.clone()]);
        assert_eq!(r, Err(2), "{other:?}");
        assert_eq!(runs, 2);
        assert_eq!(said, [vec![retry_line(2)], last].concat(), "{other:?}");
    }
}

#[test]
fn a_failure_that_is_not_a_wrong_passphrase_shows_what_was_written_once() {
    let (r, runs, said) = run(
        true,
        vec![Attempt::Exited {
            code: 255,
            stderr: b"Couldn't load public key /k/id: No such file or directory\r\n".to_vec(),
        }],
    );
    assert_eq!(r, Err(1));
    assert_eq!(runs, 1);
    assert_eq!(
        said,
        ["ssh-keygen said:\nCouldn't load public key /k/id: No such file or directory"]
    );
    // A run that did not exit by itself has nothing to show, and neither
    // has one that wrote nothing.
    for quiet in [
        Attempt::Stopped,
        Attempt::Exited {
            code: 1,
            stderr: Vec::new(),
        },
    ] {
        let (r, _, said) = run(true, vec![quiet]);
        assert_eq!(r, Err(1));
        assert!(said.is_empty());
    }
}

#[test]
fn a_run_that_is_followed_by_another_shows_nothing_of_its_own() {
    let (r, _, said) = run(
        true,
        vec![wrong(), wrong(), Attempt::Signed(b"sig".to_vec())],
    );
    assert_eq!(r, Ok(b"sig".to_vec()));
    assert!(said.iter().all(|l| !l.contains("ssh-keygen said")
        && !l.contains("Load key")
        && !l.contains("incorrect passphrase")));
}

#[test]
fn what_is_shown_has_no_control_character_but_the_line_feed() {
    assert_eq!(SAID_LINE, "ssh-keygen said:");
    assert_eq!(said_text(b""), None);
    assert_eq!(said_text(b"\n").unwrap(), "ssh-keygen said:\n");
    // One line end at the end is the writer's; CR LF is one line end.
    assert_eq!(said_text(b"a\r\nb\r\n").unwrap(), "ssh-keygen said:\na\nb");
    assert_eq!(said_text(b"a\nb").unwrap(), "ssh-keygen said:\na\nb");
    assert_eq!(said_text(b"a\n\n").unwrap(), "ssh-keygen said:\na\n");
    // A carriage return anywhere else would overwrite the line.
    assert_eq!(
        said_text(b"bad\rgood\r\r\n\r").unwrap(),
        "ssh-keygen said:\nbad?good?\n?"
    );
    // Escape sequences, other control characters, DEL and bytes above
    // ASCII.
    assert_eq!(
        said_text(b"\x1b[2J\x1b[31mred\x1b]0;title\x07\n").unwrap(),
        "ssh-keygen said:\n?[2J?[31mred?]0;title?"
    );
    assert_eq!(
        said_text(b"a\0b\tc\x08d\x0be\x0cf\x7fg\x9bh\xc2\x9bi\xe2\x80\xaej").unwrap(),
        "ssh-keygen said:\na?b?c?d?e?f?g?h??i???j"
    );
    for b in 0..=255u8 {
        let t = said_text(&[b'x', b, b'y']).unwrap();
        let body = t.strip_prefix("ssh-keygen said:\n").unwrap();
        let want = match b {
            b'\n' => "x\ny".to_string(),
            b' '..=b'~' => format!("x{}y", char::from(b)),
            _ => "x?y".to_string(),
        };
        assert_eq!(body, want, "{b}");
    }
}

#[test]
fn what_is_shown_is_cut_at_8_kib() {
    assert_eq!(MAX_STDERR, 8192);
    let head = "ssh-keygen said:\n";
    let exact = vec![b'a'; MAX_STDERR];
    assert_eq!(said_text(&exact).unwrap().len(), head.len() + MAX_STDERR);
    let more = vec![b'a'; MAX_STDERR + 1];
    assert_eq!(said_text(&more), said_text(&exact));
    let much = [vec![b'\x1b'; 3 * MAX_STDERR], b"tail\n".to_vec()].concat();
    let t = said_text(&much).unwrap();
    assert_eq!(t, format!("{head}{}", "?".repeat(MAX_STDERR)));
    // The cut is made before anything is replaced or dropped: a line end
    // across it is not put together again.
    let mut edge = vec![b'a'; MAX_STDERR - 1];
    edge.extend_from_slice(b"\r\nrest");
    let t = said_text(&edge).unwrap();
    assert_eq!(t, format!("{head}{}?", "a".repeat(MAX_STDERR - 1)));
    let (r, _, said) = run(
        true,
        vec![Attempt::Exited {
            code: 255,
            stderr: much,
        }],
    );
    assert_eq!(r, Err(1));
    assert_eq!(said, [format!("{head}{}", "?".repeat(MAX_STDERR))]);
}

#[test]
fn nothing_is_run_again_without_a_terminal() {
    let (r, runs, said) = run(false, vec![wrong()]);
    assert_eq!(r, Err(1));
    assert_eq!(runs, 1);
    // No line of a further run; the run ended the signing, so what it
    // wrote is shown.
    assert_eq!(said, [said_text(&wrong_line(KEY, b"\r\n")).unwrap()]);
}

#[test]
fn nothing_is_run_again_when_the_line_cannot_be_shown() {
    let mut runs = 0;
    let r = sign_with_retries(
        KEY,
        true,
        &mut || {
            runs += 1;
            wrong()
        },
        &mut |_| false,
    );
    assert_eq!(r, Err(1));
    assert_eq!(runs, 1);
    // The run then ended the signing: what it wrote is offered once.
    let mut asked = Vec::new();
    let r = sign_with_retries(KEY, true, &mut || wrong(), &mut |l| {
        asked.push(l.to_string());
        false
    });
    assert_eq!(r, Err(1));
    assert_eq!(
        asked,
        [retry_line(2), said_text(&wrong_line(KEY, b"\r\n")).unwrap()]
    );
}

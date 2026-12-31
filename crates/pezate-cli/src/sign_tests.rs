// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The passphrase check and the environment of every `ssh-keygen` run,
//! with a fake `ssh-keygen` that records how it was started, and with
//! the real one on synthetic keys.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use super::*;

static N: AtomicUsize = AtomicUsize::new(0);

/// A fresh temporary directory, removed on drop.
struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp(tag: &str) -> TmpDir {
    let d = std::env::temp_dir().join(format!(
        "pezate-cli-sign-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    TmpDir(d)
}

/// Write the executable `path` with `text` from a child `sh`, so that no
/// write descriptor of it is ever open in this process: a child forked
/// by another test thread meanwhile could hold it and make the exec fail
/// with ETXTBSY.
fn write_program(path: &Path, text: &str) {
    use std::io::Write;
    let mut c = Command::new("/bin/sh")
        .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(text.as_bytes()).unwrap();
    assert!(c.wait().unwrap().success());
}

/// A fake `ssh-keygen` in `dir`: appends its arguments (one `[arg]` each)
/// to `calls`, writes its environment to `env`, where its standard input,
/// output and error point to `stdio`, its pid and process group to `ids`,
/// then exits with `exit`; with `hang`, it starts a `sleep` (its pid in
/// `sleeppid`) and waits for it instead.
fn fake(dir: &Path, exit: u8, hang: bool) -> String {
    let p = dir.join("ssh-keygen");
    let end = if hang {
        "sleep 30 &\necho $! > \"$d/sleeppid\"\nwait\n".to_string()
    } else {
        format!("exit {exit}\n")
    };
    write_program(
        &p,
        &format!(
            "#!/bin/sh\nd='{}'\n\
             {{ printf call; for x in \"$@\"; do printf ' [%s]' \"$x\"; done; echo; }} >> \"$d/calls\"\n\
             env > \"$d/env\"\n\
             s=\"$(readlink /proc/$$/fd/0) $(readlink /proc/$$/fd/1) $(readlink /proc/$$/fd/2)\"; echo \"$s\" > \"$d/stdio\"\n\
             echo \"$$ $(cut -d' ' -f5 /proc/$$/stat)\" > \"$d/ids\"\n{end}",
            dir.display()
        ),
    );
    p.to_str().unwrap().to_string()
}

fn calls(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("calls")).unwrap_or_default()
}

#[test]
fn a_key_that_opens_without_a_passphrase_is_refused() {
    let d = tmp("nopass");
    let prog = fake(&d.0, 0, false);
    let key = d.0.join("approval_ed25519");
    let e = require_passphrase(&prog, &key).unwrap_err();
    assert_eq!(e.code, NO_PASSPHRASE);
    assert_eq!(NO_PASSPHRASE, "approval_key_no_passphrase");
    // Run once, with the empty passphrase only, and nothing signed.
    assert_eq!(
        calls(&d.0),
        format!("call [-y] [-P] [] [-f] [{}]\n", key.display())
    );
}

#[test]
fn any_other_end_goes_on_to_the_signature() {
    // 255: a passphrase is needed (or the file cannot be opened); the
    // signature that follows asks for it, or fails.
    for code in [255, 1, 2] {
        let d = tmp("withpass");
        let prog = fake(&d.0, code, false);
        assert!(require_passphrase(&prog, &d.0.join("k")).is_ok(), "{code}");
    }
}

#[test]
fn a_missing_ssh_keygen_is_refused() {
    let d = tmp("missing");
    let e = require_passphrase(d.0.join("no-such").to_str().unwrap(), &d.0.join("k"));
    assert_eq!(e.unwrap_err().code, "ssh_keygen_not_found");
}

/// Whether `pid` is gone or a zombie, within two seconds.
fn ends(pid: &str) -> bool {
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(_) => return true,
            Ok(s) if s.rsplit(") ").next().is_some_and(|r| r.starts_with('Z')) => return true,
            Ok(_) if Instant::now() > until => return false,
            Ok(_) => std::thread::sleep(Duration::from_millis(20)),
        }
    }
}

#[test]
fn a_timeout_refuses_and_kills_the_child_and_its_group() {
    let d = tmp("hang");
    let prog = fake(&d.0, 0, true);
    let started = Instant::now();
    let e = require_passphrase_within(&prog, &d.0.join("k"), Duration::from_millis(500));
    assert_eq!(e.unwrap_err().code, "ssh_keygen_failed");
    assert!(started.elapsed() < Duration::from_secs(5));
    let ids = std::fs::read_to_string(d.0.join("ids")).unwrap();
    let pid = ids.split_whitespace().next().unwrap().to_string();
    let sleeper = std::fs::read_to_string(d.0.join("sleeppid")).unwrap();
    assert!(ends(&pid), "child {pid} still runs");
    assert!(ends(sleeper.trim()), "its sleep {sleeper} still runs");
    assert_eq!(PASSPHRASE_TIMEOUT, Duration::from_secs(10));
}

#[test]
fn the_check_runs_without_a_shell_the_agent_or_a_terminal() {
    let c = passphrase_command("/usr/bin/ssh-keygen", Path::new("/k/approval_ed25519"));
    assert_eq!(c.get_program(), "/usr/bin/ssh-keygen");
    let args: Vec<_> = c.get_args().map(|a| a.to_str().unwrap()).collect();
    assert_eq!(args, ["-y", "-P", "", "-f", "/k/approval_ed25519"]);
    let removed: Vec<_> = c
        .get_envs()
        .filter(|(_, v)| v.is_none())
        .map(|(k, _)| k.to_str().unwrap().to_string())
        .collect();
    for v in AGENT_VARS {
        assert!(removed.iter().any(|r| r == v), "{v}");
    }
    assert_eq!(
        AGENT_VARS,
        [
            "SSH_AUTH_SOCK",
            "SSH_ASKPASS",
            "SSH_ASKPASS_REQUIRE",
            "DISPLAY",
            "WAYLAND_DISPLAY"
        ]
    );
    // As it is run: standard input, output and error on /dev/null, in a
    // process group of its own, none of the variables set.
    let d = tmp("stdio");
    let prog = fake(&d.0, 255, false);
    require_passphrase(&prog, &d.0.join("k")).unwrap();
    let stdio = std::fs::read_to_string(d.0.join("stdio")).unwrap();
    assert_eq!(stdio, "/dev/null /dev/null /dev/null\n");
    let ids = std::fs::read_to_string(d.0.join("ids")).unwrap();
    let mut it = ids.split_whitespace();
    assert_eq!(it.next(), it.next(), "own process group");
    let env = std::fs::read_to_string(d.0.join("env")).unwrap();
    for v in AGENT_VARS {
        assert!(!env.lines().any(|l| l.starts_with(&format!("{v}="))), "{v}");
    }
}

#[test]
fn signing_runs_without_the_agent() {
    for ns in [
        pezate_approval::NAMESPACE,
        pezate_approval::ROLLBACK_NAMESPACE,
        pezate_approval::KEEP_NAMESPACE,
    ] {
        let c = sign_command("/usr/bin/ssh-keygen", ns, Path::new("/k/id"));
        let args: Vec<_> = c.get_args().map(|a| a.to_str().unwrap()).collect();
        assert_eq!(
            args,
            [
                "-q",
                "-Y",
                "sign",
                "-n",
                ns,
                "-O",
                "hashalg=sha512",
                "-f",
                "/k/id"
            ]
        );
        let removed: Vec<_> = c
            .get_envs()
            .filter(|(_, v)| v.is_none())
            .map(|(k, _)| k.to_str().unwrap().to_string())
            .collect();
        for v in AGENT_VARS {
            assert!(removed.iter().any(|r| r == v), "{ns} {v}");
        }
    }
}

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

/// The passphrase of the synthetic key: a test value only. Products
/// never put a passphrase on a command line.
const TEST_PASSPHRASE: &str = "synthetic-test-pp";

/// A synthetic ed25519 key at `dir/name`, with `passphrase`.
fn make_key(prog: &str, dir: &Path, name: &str, passphrase: &str) -> PathBuf {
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

#[test]
fn the_real_ssh_keygen_tells_the_two_keys_apart() {
    let Some(prog) = real_ssh_keygen() else {
        return;
    };
    let d = tmp("real");
    let nopass = make_key(prog, &d.0, "nopass", "");
    let withpass = make_key(prog, &d.0, "withpass", TEST_PASSPHRASE);
    assert_eq!(
        require_passphrase(prog, &nopass).unwrap_err().code,
        NO_PASSPHRASE
    );
    assert!(require_passphrase(prog, &withpass).is_ok());
    // A missing file is not told apart: the signature fails later.
    assert!(require_passphrase(prog, &d.0.join("none")).is_ok());
}

/// The child half of [`an_agent_holding_the_key_does_not_sign_for_it`]:
/// run in a process of its own, with `SSH_AUTH_SOCK` naming an agent that
/// holds the key, and no terminal.
#[test]
#[ignore = "run by an_agent_holding_the_key_does_not_sign_for_it"]
fn agent_child() {
    let Some(key) = std::env::var_os("PEZATE_TEST_AGENT_KEY") else {
        return;
    };
    assert!(std::env::var_os("SSH_AUTH_SOCK").is_some());
    let e = sign(
        "/usr/bin/ssh-keygen",
        Path::new(&key),
        b"synthetic message\n",
    );
    assert_eq!(e.unwrap_err().code, "ssh_keygen_failed");
}

/// Kills the agent on drop.
struct Agent(std::process::Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn an_agent_holding_the_key_does_not_sign_for_it() {
    let Some(prog) = real_ssh_keygen() else {
        return;
    };
    let tools = ["/usr/bin/ssh-agent", "/usr/bin/ssh-add", "/usr/bin/setsid"];
    if !tools.iter().all(|t| Path::new(t).exists()) {
        if std::env::var_os("PEZATE_REQUIRE_SSH_KEYGEN").is_some() {
            panic!("ssh-agent, ssh-add and setsid are required");
        }
        eprintln!("skipped: ssh-agent, ssh-add or setsid not found");
        return;
    }
    let d = tmp("agent");
    let key = make_key(prog, &d.0, "withpass", TEST_PASSPHRASE);
    let sock = d.0.join("agent.sock");
    let _agent = Agent(
        Command::new("/usr/bin/ssh-agent")
            .arg("-D")
            .arg("-a")
            .arg(&sock)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(Instant::now() < until, "the agent did not start");
        std::thread::sleep(Duration::from_millis(20));
    }
    // The key goes into the agent through a test askpass program.
    let askpass = d.0.join("askpass");
    write_program(&askpass, &format!("#!/bin/sh\necho {TEST_PASSPHRASE}\n"));
    let added = Command::new("/usr/bin/setsid")
        .arg("-w")
        .arg("/usr/bin/ssh-add")
        .arg(&key)
        .env("SSH_AUTH_SOCK", &sock)
        .env("SSH_ASKPASS", &askpass)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", ":0")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(added.success(), "ssh-add");
    // With the agent and without a terminal, ssh-keygen itself signs
    // without the passphrase being typed ...
    let direct = Command::new("/usr/bin/setsid")
        .arg("-w")
        .arg(prog)
        .args(["-q", "-Y", "sign", "-n", "test@pezate.invalid", "-f"])
        .arg(&key)
        .env("SSH_AUTH_SOCK", &sock)
        .env_remove("SSH_ASKPASS")
        .env_remove("DISPLAY")
        .env_remove("WAYLAND_DISPLAY")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(direct.success(), "the agent signs by itself");
    // ... but pezate's signature, from a process that has the same
    // SSH_AUTH_SOCK and no terminal, does not.
    let exe = std::env::current_exe().unwrap();
    let child = Command::new("/usr/bin/setsid")
        .arg("-w")
        .arg(exe)
        .args([
            "--exact",
            "sign::tests::agent_child",
            "--ignored",
            "--quiet",
        ])
        .env("SSH_AUTH_SOCK", &sock)
        .env("PEZATE_TEST_AGENT_KEY", &key)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .unwrap();
    assert!(child.status.success(), "the signature without the agent");
    // The child test ran (a wrong name would run none and pass).
    let out = String::from_utf8_lossy(&child.stdout);
    assert!(out.contains(" 1 passed"), "{out}");
}

/// A fake `ssh-keygen` for signing in `dir`: each run appends `run` to
/// `runs` and the SHA-256 of its standard input to `sums`. The first
/// `fail` runs write `fail_text` (with `KEY` replaced by its last
/// argument, the key's path) to standard error and exit with 255; the
/// runs after them print `signature` and exit with 0.
fn signing_fake(dir: &Path, fail: usize, fail_text: &str) -> String {
    let p = dir.join("ssh-keygen-sign");
    write_program(
        &p,
        &format!(
            "#!/bin/sh\nd='{}'\n\
             for key in \"$@\"; do :; done\n\
             sha256sum | cut -d' ' -f1 >> \"$d/sums\"\n\
             echo run >> \"$d/runs\"\n\
             n=$(wc -l < \"$d/runs\")\n\
             if [ \"$n\" -le {fail} ]; then\n\
             printf '{fail_text}' | sed \"s|KEY|$key|\" >&2\n\
             exit 255\n\
             fi\n\
             echo signature\n",
            dir.display()
        ),
    );
    p.to_str().unwrap().to_string()
}

/// The wrong-passphrase line as the fake prints it (`printf` format).
const WRONG: &str = "Load key \"KEY\": incorrect passphrase supplied to decrypt private key\\r\\n";

/// Sign `message` with the fake of `dir`; the result and the lines shown.
fn sign_on(
    dir: &Path,
    prog: &str,
    terminal: bool,
    message: &[u8],
) -> (Result<Vec<u8>, Stop>, Vec<String>) {
    let mut said = Vec::new();
    let r = sign_in_on(
        prog,
        pezate_approval::NAMESPACE,
        &dir.join("approval_ed25519"),
        message,
        terminal,
        &mut |l| {
            said.push(l.to_string());
            true
        },
    );
    (r, said)
}

fn sums(dir: &Path) -> Vec<String> {
    std::fs::read_to_string(dir.join("sums"))
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

/// The SHA-256 of `message`, by the same program the fake uses.
fn sha256(dir: &Path, message: &[u8]) -> String {
    let f = dir.join("message");
    std::fs::write(&f, message).unwrap();
    let out = Command::new("sha256sum").arg(&f).output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()[..64].to_string()
}

const MESSAGE: &[u8] = b"{\"synthetic\":\"approval record\"}\n";

#[test]
fn a_wrong_passphrase_is_asked_again_and_the_same_bytes_are_signed() {
    for wrong in [1, 2] {
        let d = tmp("retry");
        let prog = signing_fake(&d.0, wrong, WRONG);
        let (r, said) = sign_on(&d.0, &prog, true, MESSAGE);
        assert_eq!(r.unwrap(), b"signature\n", "{wrong}");
        let lines: Vec<String> = (2..=wrong + 1)
            .map(|i| {
                format!("The passphrase did not unlock the approval key. Try again ({i} of 3):")
            })
            .collect();
        assert_eq!(said, lines);
        // Every run got the same bytes.
        assert_eq!(sums(&d.0), vec![sha256(&d.0, MESSAGE); wrong + 1]);
    }
}

#[test]
fn the_third_wrong_passphrase_fails_as_before() {
    let d = tmp("three");
    // The fake would fail a fourth and a fifth time too.
    let prog = signing_fake(&d.0, 5, WRONG);
    let (r, said) = sign_on(&d.0, &prog, true, MESSAGE);
    assert_eq!(r.unwrap_err().code, "ssh_keygen_failed");
    // What the third run wrote is shown once, after the fixed line, with
    // its CR LF as one line end; what the first two wrote is not.
    let last = format!(
        "ssh-keygen said:\nLoad key \"{}\": incorrect passphrase supplied to decrypt private key",
        d.0.join("approval_ed25519").display()
    );
    assert_eq!(
        said,
        [
            "The passphrase did not unlock the approval key. Try again (2 of 3):",
            "The passphrase did not unlock the approval key. Try again (3 of 3):",
            last.as_str()
        ]
    );
    assert_eq!(sums(&d.0), vec![sha256(&d.0, MESSAGE); 3]);
}

#[test]
fn a_failure_that_is_not_a_wrong_passphrase_shows_its_standard_error_once() {
    let d = tmp("said");
    let key = d.0.join("approval_ed25519");
    // An escape sequence, a bell, a tab and a lone carriage return in
    // what the run wrote.
    let prog = signing_fake(
        &d.0,
        5,
        "\\033[31mCould not load KEY\\007\\r\\n\\tsecond\\rline\\n",
    );
    let (r, said) = sign_on(&d.0, &prog, true, MESSAGE);
    let e = r.unwrap_err();
    assert_eq!(e.code, "ssh_keygen_failed");
    assert_eq!(
        said,
        [format!(
            "ssh-keygen said:\n?[31mCould not load {}?\n?second?line",
            key.display()
        )]
    );
    assert_eq!(sums(&d.0).len(), 1);
    // The error is the code alone: nothing of the text is in it.
    assert_eq!(e.to_string(), "ssh_keygen_failed");
}

#[test]
fn the_standard_error_shown_is_cut_at_8_kib_and_the_rest_is_dropped() {
    let d = tmp("much");
    let p = d.0.join("ssh-keygen-much");
    // 300000 bytes, more than a pipe holds, before the message is read.
    write_program(
        &p,
        "#!/bin/sh\nhead -c 300000 /dev/zero | tr '\\000' 'a' >&2\ncat > /dev/null\nexit 255\n",
    );
    let (r, said) = sign_on(&d.0, p.to_str().unwrap(), true, MESSAGE);
    assert_eq!(r.unwrap_err().code, "ssh_keygen_failed");
    assert_eq!(pezate_approval::signing::MAX_STDERR, 8192);
    assert_eq!(said, [format!("ssh-keygen said:\n{}", "a".repeat(8192))]);
    // No more than one byte over the limit is kept of it.
    let kept = read_capped(&[b'a'; 300_000][..], 8193).unwrap();
    assert_eq!(kept.len(), 8193);
    assert_eq!(read_capped(&b"short"[..], 8193).unwrap(), b"short");
}

#[test]
fn another_failure_is_not_run_again() {
    for text in [
        // Nothing on standard error.
        "",
        // A missing key.
        "Couldn't load public key KEY: No such file or directory\\r\\n",
        // The line for another key.
        "Load key \"/another/key\": incorrect passphrase supplied to decrypt private key\\r\\n",
        // The prompt in front of the line: ssh-keygen had no terminal.
        "Enter passphrase: Load key \"KEY\": incorrect passphrase supplied to decrypt private key\\r\\n",
        // A second line.
        "Load key \"KEY\": incorrect passphrase supplied to decrypt private key\\r\\nmore\\n",
    ] {
        let d = tmp("other");
        let prog = signing_fake(&d.0, 5, text);
        let (r, said) = sign_on(&d.0, &prog, true, MESSAGE);
        assert_eq!(r.unwrap_err().code, "ssh_keygen_failed", "{text}");
        // No line of a further run; what it wrote, when it wrote
        // something, once.
        assert_eq!(said.len(), usize::from(!text.is_empty()), "{text}");
        assert!(
            said.iter().all(|l| l.starts_with("ssh-keygen said:\n")),
            "{text}"
        );
        assert_eq!(sums(&d.0).len(), 1, "{text}");
    }
}

#[test]
fn nothing_is_run_again_without_a_terminal() {
    let d = tmp("notty");
    let prog = signing_fake(&d.0, 1, WRONG);
    let (r, said) = sign_on(&d.0, &prog, false, MESSAGE);
    assert_eq!(r.unwrap_err().code, "ssh_keygen_failed");
    // The run ended the signing, so what it wrote is shown.
    assert_eq!(said.len(), 1);
    assert!(said[0].starts_with("ssh-keygen said:\nLoad key \""));
    assert_eq!(sums(&d.0).len(), 1);
}

#[test]
fn a_run_killed_by_a_signal_is_not_run_again() {
    let d = tmp("signal");
    let p = d.0.join("ssh-keygen-killed");
    write_program(
        &p,
        &format!(
            "#!/bin/sh\nd='{}'\nfor key in \"$@\"; do :; done\ncat > /dev/null\n\
             echo run >> \"$d/runs\"\n\
             echo \"Load key \\\"$key\\\": incorrect passphrase supplied to decrypt private key\" >&2\n\
             kill -KILL $$\nsleep 5\n",
            d.0.display()
        ),
    );
    let (r, said) = sign_on(&d.0, p.to_str().unwrap(), true, MESSAGE);
    assert_eq!(r.unwrap_err().code, "ssh_keygen_failed");
    assert!(said.is_empty());
    assert_eq!(std::fs::read_to_string(d.0.join("runs")).unwrap(), "run\n");
}

#[test]
fn a_missing_ssh_keygen_is_not_run_again() {
    let d = tmp("nosign");
    let (r, said) = sign_on(&d.0, d.0.join("no-such").to_str().unwrap(), true, MESSAGE);
    assert_eq!(r.unwrap_err().code, "ssh_keygen_not_found");
    assert!(said.is_empty());
}

#[test]
fn the_standard_error_of_a_signing_run_is_a_pipe() {
    // It is read to tell a wrong passphrase apart, and never goes to
    // the terminal as the run wrote it. A run that wrote nothing shows
    // nothing.
    let d = tmp("pipe");
    let prog = fake(&d.0, 1, false);
    let (r, said) = sign_on(&d.0, &prog, true, MESSAGE);
    assert_eq!(r.unwrap_err().code, "ssh_keygen_failed");
    assert!(said.is_empty());
    let stdio = std::fs::read_to_string(d.0.join("stdio")).unwrap();
    let fds: Vec<&str> = stdio.split_whitespace().collect();
    assert_eq!(fds.len(), 3, "{stdio}");
    assert!(fds.iter().all(|f| f.starts_with("pipe:")), "{stdio}");
}

#[test]
fn a_message_the_run_did_not_read_is_never_a_signature() {
    // Larger than a pipe holds, and a program that reads none of it.
    let big = vec![b'x'; 1024 * 1024];
    let d = tmp("unread");
    let p = d.0.join("ssh-keygen-unread");
    write_program(&p, "#!/bin/sh\necho signature\nexit 0\n");
    let (r, said) = sign_on(&d.0, p.to_str().unwrap(), true, &big);
    assert_eq!(r.unwrap_err().code, "ssh_keygen_failed");
    assert!(said.is_empty());
    // A wrong passphrase before the message was read is still asked
    // again, and the next run gets the whole message.
    let d = tmp("unread-wrong");
    let p = d.0.join("ssh-keygen-unread-wrong");
    write_program(
        &p,
        &format!(
            "#!/bin/sh\nd='{}'\nfor key in \"$@\"; do :; done\n\
             if [ ! -e \"$d/ran\" ]; then\n\
             : > \"$d/ran\"\n\
             printf 'Load key \"%s\": incorrect passphrase supplied to decrypt private key\\r\\n' \"$key\" >&2\n\
             exit 255\n\
             fi\n\
             wc -c > \"$d/count\"\necho signature\n",
            d.0.display()
        ),
    );
    let (r, said) = sign_on(&d.0, p.to_str().unwrap(), true, &big);
    assert_eq!(r.unwrap(), b"signature\n");
    assert_eq!(said.len(), 1);
    assert_eq!(
        std::fs::read_to_string(d.0.join("count")).unwrap().trim(),
        "1048576"
    );
}

/// A terminal that cannot be opened is refused with the fixed code; one
/// that can be opened for reading and writing passes. The paths are
/// files of the test: the real terminal is never opened here.
#[test]
fn a_terminal_that_cannot_be_opened_is_refused() {
    assert_eq!(NO_TERMINAL, "approval_key_no_terminal");
    assert_eq!(TERMINAL, "/dev/tty");
    let d = tmp("tty");
    // No such file, as with no controlling terminal.
    let e = require_terminal_at(&d.0.join("no-such")).unwrap_err();
    assert_eq!(e.code, NO_TERMINAL);
    // A directory cannot be opened for writing.
    assert_eq!(require_terminal_at(&d.0).unwrap_err().code, NO_TERMINAL);
    // A path through a file is not a path.
    let file = d.0.join("tty");
    std::fs::write(&file, b"kept").unwrap();
    let e = require_terminal_at(&file.join("x")).unwrap_err();
    assert_eq!(e.code, NO_TERMINAL);
    // A file that opens for reading and writing passes, and is left as
    // it was: nothing is read, written or cut.
    require_terminal_at(&file).unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), b"kept");
    require_terminal_at(Path::new("/dev/null")).unwrap();
}

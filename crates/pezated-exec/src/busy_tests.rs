// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `pezated-exec --busy` on temporary state folders: idle, each busy
//! state, a missing file, a link, a wrong owner or mode, bad JSON.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use pezate_ipc::State;

use crate::busy::{self, check, check_file, read, Answer, BUSY_STATES};

const GENESIS: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn uid() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

/// A fresh root holding `state` (0700) and a passwd naming this user as
/// `pezate-exec` with uid `exec_uid`.
struct Dir {
    root: PathBuf,
}

impl Dir {
    fn new(tag: &str) -> Dir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("pezate-busy-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("state")).unwrap();
        std::fs::set_permissions(root.join("state"), std::fs::Permissions::from_mode(0o700))
            .unwrap();
        let d = Dir { root };
        d.passwd(uid());
        d
    }
    fn state(&self) -> PathBuf {
        self.root.join("state")
    }
    fn file(&self) -> PathBuf {
        self.state().join(crate::audit::STATE_NAME)
    }
    fn passwd_path(&self) -> PathBuf {
        self.root.join("passwd")
    }
    fn passwd(&self, exec_uid: u32) {
        std::fs::write(
            self.passwd_path(),
            format!(
                "root:x:0:0::/root:/bin/sh\npezate-exec:x:{exec_uid}:{exec_uid}::/:/usr/sbin/nologin\n"
            ),
        )
        .unwrap();
    }
    fn write(&self, bytes: &[u8]) {
        std::fs::write(self.file(), bytes).unwrap();
        std::fs::set_permissions(self.file(), std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    fn check(&self) -> Answer {
        check(&self.state(), &self.passwd_path())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn plan(id: &str, state: &str) -> serde_json::Value {
    serde_json::json!({
        "proc": {"plan_id": id},
        "plan_hash": GENESIS,
        "state": state,
    })
}

/// A state file as the daemon writes it (outer version 2), with these
/// procedures in the executor's state.
fn state_bytes(plans: Vec<serde_json::Value>) -> Vec<u8> {
    let exec = serde_json::json!({
        "v": 1, "plans": plans, "used_ids": {}, "seq": 1, "paused": false,
        "manual_rollbacks": [],
    });
    outer(Some(exec.to_string()))
}

fn outer(exec: Option<String>) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "v": crate::audit::SAVED_VERSION,
        "host_id": "0123456789abcdef0123456789abcdef",
        "log": {"file": "audit.jsonl", "genesis": GENESIS, "last_seq": null, "head": GENESIS},
        "exec": exec,
        "notify_seq": 0,
    }))
    .unwrap()
}

#[test]
fn answers_print_one_line_and_exit_by_kind() {
    assert_eq!(
        (Answer::Idle.line(), Answer::Idle.exit_code()),
        ("idle".into(), 0)
    );
    let b = Answer::Busy {
        plan_id: "pp-7".into(),
        state: State::RollingBack,
    };
    assert_eq!(
        (b.line(), b.exit_code()),
        ("busy pp-7 rolling_back".into(), 1)
    );
    let u = Answer::Unreadable("state_link");
    assert_eq!(
        (u.line(), u.exit_code()),
        ("unreadable state_link".into(), 2)
    );
}

#[test]
fn idle_when_nothing_is_in_progress() {
    let d = Dir::new("idle");
    // The daemon's first start: no executor state yet.
    d.write(&outer(None));
    assert_eq!(d.check(), Answer::Idle);
    d.write(&state_bytes(vec![]));
    assert_eq!(d.check(), Answer::Idle);
    for st in [
        "pending",
        "awaiting_second",
        "approved",
        "done",
        "rejected",
        "expired",
        "invalid",
        "rolled_back",
        "needs_attention",
    ] {
        d.write(&state_bytes(vec![plan("pp-1", st)]));
        assert_eq!(d.check(), Answer::Idle, "{st}");
    }
}

#[test]
fn each_busy_state_is_busy() {
    let d = Dir::new("busy");
    assert_eq!(BUSY_STATES.len(), 4);
    for st in BUSY_STATES {
        let name = busy::state_name(*st);
        d.write(&state_bytes(vec![
            plan("pp-1", "done"),
            plan("pp-2", &name),
            plan("pp-3", "pending"),
        ]));
        let got = d.check();
        assert_eq!(
            got,
            Answer::Busy {
                plan_id: "pp-2".into(),
                state: *st
            }
        );
        assert_eq!(got.line(), format!("busy pp-2 {name}"));
        assert_eq!(got.exit_code(), 1);
    }
    let names: Vec<String> = BUSY_STATES.iter().map(|s| busy::state_name(*s)).collect();
    assert_eq!(
        names,
        ["running", "verifying", "rolling_back", "awaiting_reboot"]
    );
    // The first in the file's order.
    d.write(&state_bytes(vec![
        plan("pp-4", "awaiting_reboot"),
        plan("pp-5", "running"),
    ]));
    assert_eq!(d.check().line(), "busy pp-4 awaiting_reboot");
    // A busy plan whose id is not of the plan id form is not printed.
    d.write(&state_bytes(vec![plan("pp-1 x\nidle", "running")]));
    assert_eq!(d.check(), Answer::Unreadable("state_invalid"));
}

#[test]
fn a_missing_file_or_folder_is_idle() {
    // A fresh install: the folder exists, the daemon has not written yet.
    let d = Dir::new("missing");
    assert_eq!(d.check(), Answer::Idle);
    // No folder at all; the user is not even looked up.
    let gone = d.root.join("nowhere");
    assert_eq!(check(&gone, &d.root.join("no-passwd")), Answer::Idle);
    // A missing file needs a good folder all the same.
    std::fs::set_permissions(d.state(), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(d.check(), Answer::Unreadable("state_dir_invalid"));
}

#[test]
fn links_are_not_followed() {
    let d = Dir::new("link");
    let real = d.state().join("real.json");
    std::fs::write(&real, state_bytes(vec![plan("pp-1", "running")])).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::os::unix::fs::symlink(&real, d.file()).unwrap();
    assert_eq!(d.check(), Answer::Unreadable("state_link"));
    // The folder as a link.
    let d = Dir::new("dirlink");
    d.write(&state_bytes(vec![plan("pp-1", "running")]));
    let moved = d.root.join("state-real");
    std::fs::rename(d.state(), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, d.state()).unwrap();
    assert_eq!(d.check(), Answer::Unreadable("state_dir_invalid"));
    // Not a regular file.
    let d = Dir::new("notfile");
    std::fs::create_dir(d.file()).unwrap();
    assert_eq!(d.check(), Answer::Unreadable("state_unreadable"));
}

#[test]
fn owner_and_mode_are_checked() {
    let d = Dir::new("owner");
    d.write(&state_bytes(vec![plan("pp-1", "running")]));
    assert_eq!(d.check().exit_code(), 1);
    // The executor is another uid: the folder is not its.
    d.passwd(uid() + 1);
    assert_eq!(d.check(), Answer::Unreadable("state_dir_invalid"));
    // No such user, or no passwd.
    std::fs::write(d.passwd_path(), "root:x:0:0::/root:/bin/sh\n").unwrap();
    assert_eq!(d.check(), Answer::Unreadable("user_missing"));
    std::fs::remove_file(d.passwd_path()).unwrap();
    assert_eq!(d.check(), Answer::Unreadable("users_unreadable"));
    d.passwd(uid());
    // The file's owner, on stat values (a test cannot chown).
    let st = rustix::fs::stat(d.file()).unwrap();
    assert_eq!(check_file(&st, uid() + 1), Err("state_wrong_owner"));
    assert_eq!(check_file(&st, uid()), Ok(()));
    // The folder open to group or others.
    for mode in [0o750, 0o705, 0o755] {
        std::fs::set_permissions(d.state(), std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            d.check(),
            Answer::Unreadable("state_dir_invalid"),
            "{mode:o}"
        );
    }
    std::fs::set_permissions(d.state(), std::fs::Permissions::from_mode(0o700)).unwrap();
    // The file writable by group or others.
    for mode in [0o620, 0o602, 0o666] {
        std::fs::set_permissions(d.file(), std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(d.check(), Answer::Unreadable("state_too_open"), "{mode:o}");
    }
    // Readable by others is not a trust question.
    std::fs::set_permissions(d.file(), std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(d.check().exit_code(), 1);
}

#[test]
fn bad_content_is_unreadable() {
    let d = Dir::new("json");
    for bad in [
        &b"not json"[..],
        b"",
        b"[2]",
        b"{}",
        // An unknown field: the daemon's strict format.
        br#"{"v":2,"host_id":"0123456789abcdef0123456789abcdef","log":{"file":"audit.jsonl","genesis":"x","last_seq":null,"head":"x"},"exec":null,"extra":1}"#,
    ] {
        d.write(bad);
        assert_eq!(
            d.check(),
            Answer::Unreadable("state_invalid"),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    // The executor's state inside is not JSON, or has no plans' form.
    d.write(&outer(Some("{".into())));
    assert_eq!(d.check(), Answer::Unreadable("state_invalid"));
    d.write(&outer(Some(r#"{"plans":[{"state":"running"}]}"#.into())));
    assert_eq!(d.check(), Answer::Unreadable("state_invalid"));
    d.write(&outer(Some(
        r#"{"plans":[{"proc":{"plan_id":"pp-1"},"plan_hash":"h","state":"exploding"}]}"#.into(),
    )));
    assert_eq!(d.check(), Answer::Unreadable("state_invalid"));
    // A newer executor's state is not understood.
    d.write(br#"{"v":99,"host_id":"0123456789abcdef0123456789abcdef"}"#);
    assert_eq!(d.check(), Answer::Unreadable("state_newer_version"));
}

#[test]
fn reading_writes_nothing() {
    let d = Dir::new("ro");
    let bytes = state_bytes(vec![plan("pp-1", "verifying")]);
    d.write(&bytes);
    let before = std::fs::metadata(d.file()).unwrap();
    assert_eq!(d.check().exit_code(), 1);
    assert_eq!(std::fs::read(d.file()).unwrap(), bytes);
    let after = std::fs::metadata(d.file()).unwrap();
    assert_eq!(before.mtime_nsec(), after.mtime_nsec());
    assert_eq!(before.mode(), after.mode());
    let names: Vec<_> = std::fs::read_dir(d.state())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names.len(), 1, "{names:?}");
    // The owner is looked up only once the folder exists.
    let mut asked = false;
    let gone = d.root.join("nowhere");
    assert_eq!(
        read(&gone, || {
            asked = true;
            Ok(0)
        }),
        Ok(None)
    );
    assert!(!asked);
}

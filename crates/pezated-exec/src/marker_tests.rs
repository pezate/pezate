// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The marker file beside the state file (`busy`): its bytes for each
//! state, the order of the writes around the state file (with each write
//! made to fail in turn), its agreement with `--busy`, its mtime, its
//! write at start, and `--busy` refused as root.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use pezate_exec_host::state::StateFile;
use pezate_ipc::State;

use crate::audit::{Audit, Step, MARKER_MODE, STATE_NAME};
use crate::busy::{self, Answer, Marker, BUSY_STATES, MARKER_NAME, MAX_MARKER};

const GENESIS: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

/// Every procedure state.
const ALL: &[State] = &[
    State::Pending,
    State::AwaitingSecond,
    State::Approved,
    State::Running,
    State::Verifying,
    State::Done,
    State::Rejected,
    State::Expired,
    State::Invalid,
    State::RollingBack,
    State::RolledBack,
    State::AwaitingReboot,
    State::NeedsAttention,
];

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// A fresh state (0700) and log (0750) directory, removed on drop.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Dir {
    fn new(tag: &str) -> Dir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("pezated-marker-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (d, mode) in [("state", 0o700), ("log", 0o750)] {
            std::fs::create_dir_all(root.join(d)).unwrap();
            std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        Dir(root)
    }
    fn state_path(&self) -> PathBuf {
        self.0.join("state").join(STATE_NAME)
    }
    fn marker_path(&self) -> PathBuf {
        self.0.join("state").join(MARKER_NAME)
    }
    fn open(&self) -> Audit {
        let uid = crate::env::my_uid().unwrap();
        let state = StateFile::new(self.0.join("state"), STATE_NAME, uid).unwrap();
        Audit::open(state, &self.0.join("log"), uid, false)
            .unwrap()
            .0
    }
    fn marker(&self) -> Option<Vec<u8>> {
        std::fs::read(self.marker_path()).ok()
    }
    /// What `--busy` answers from the state file on disk.
    fn answer(&self) -> Answer {
        busy::answer(&std::fs::read(self.state_path()).unwrap())
    }
}

fn mtime_ns(p: &Path) -> i128 {
    let m = std::fs::metadata(p).unwrap();
    i128::from(m.mtime()) * 1_000_000_000 + i128::from(m.mtime_nsec())
}

/// How far a file written later may still read as older, in ns.
///
/// An mtime is the kernel's coarse wall clock, which moves one tick at a
/// time (1 to 10 ms, by `CONFIG_HZ`), so two writes get the same mtime or
/// mtimes about a tick apart or more. But the host's time service may step
/// the wall clock back by a little (seen on a virtual machine: up to a few
/// hundred ns); a step between two writes in one tick gives the later
/// file the older mtime, whatever the writer does. This is far
/// above those steps and far below a tick, so it hides no order of two
/// writes the mtimes could ever tell apart.
const CLOCK_STEP: i128 = 100_000;

/// Whether the mtime of `marker` is at or after that of `state`, within
/// [`CLOCK_STEP`].
fn not_older(marker: &Path, state: &Path) -> bool {
    mtime_ns(marker) + CLOCK_STEP >= mtime_ns(state)
}

fn marker_not_older(d: &Dir) -> bool {
    not_older(&d.marker_path(), &d.state_path())
}

/// The executor's state with one procedure per state given.
fn exec(states: &[State]) -> String {
    let plans: Vec<serde_json::Value> = states
        .iter()
        .enumerate()
        .map(|(i, s)| {
            serde_json::json!({
                "proc": {"plan_id": format!("pp-{i}")},
                "plan_hash": GENESIS,
                "state": busy::state_name(*s),
            })
        })
        .collect();
    serde_json::json!({
        "v": 1, "plans": plans, "used_ids": {}, "seq": 1, "paused": false,
        "manual_rollbacks": [],
    })
    .to_string()
}

/// Set the executor's state as the daemon does: parsed once, the marker
/// from the same parse.
fn set(a: &mut Audit, states: &[State]) {
    let e = exec(states);
    let m = Marker::of_exec(Some(&e)).unwrap();
    a.set_exec(e.as_bytes(), m).unwrap();
}

/// What the marker on disk says, as a reader would take it: busy unless
/// it is exactly `idle\n`.
fn reads_idle(bytes: &[u8]) -> bool {
    bytes == b"idle\n"
}

#[test]
fn the_marker_for_each_state() {
    let want: &[(State, &[u8])] = &[
        (State::Running, b"busy running\n"),
        (State::Verifying, b"busy verifying\n"),
        (State::RollingBack, b"busy rolling_back\n"),
        (State::AwaitingReboot, b"busy awaiting_reboot\n"),
    ];
    let d = Dir::new("each");
    let mut a = d.open();
    // The first start: no executor's state, idle.
    assert_eq!(d.marker().as_deref(), Some(&b"idle\n"[..]));
    for s in ALL {
        set(&mut a, &[*s]);
        a.commit().unwrap();
        let got = d.marker().unwrap();
        let expected = want
            .iter()
            .find(|(w, _)| w == s)
            .map_or(&b"idle\n"[..], |(_, b)| *b);
        assert_eq!(got, expected, "{s:?}");
        assert!(got.len() <= MAX_MARKER);
        assert!(got.ends_with(b"\n") && got.iter().all(u8::is_ascii));
        let mode = std::fs::metadata(d.marker_path()).unwrap().mode();
        assert_eq!(mode & 0o777, MARKER_MODE);
    }
    // The busy words are `--busy`'s state names.
    for s in BUSY_STATES {
        let line = format!("busy {}\n", busy::state_name(*s));
        assert_eq!(Marker::Busy(*s).bytes(), line.as_bytes());
    }
    // No procedures at all.
    set(&mut a, &[]);
    a.commit().unwrap();
    assert_eq!(d.marker().as_deref(), Some(&b"idle\n"[..]));
    // The first busy one, in the state's order, as `--busy`.
    set(
        &mut a,
        &[State::Done, State::AwaitingReboot, State::Running],
    );
    a.commit().unwrap();
    assert_eq!(d.marker().as_deref(), Some(&b"busy awaiting_reboot\n"[..]));
}

/// The marker and `--busy` agree for every state, alone and in pairs in
/// either order.
#[test]
fn the_marker_agrees_with_busy() {
    let d = Dir::new("agree");
    let mut a = d.open();
    let mut cases: Vec<Vec<State>> = vec![vec![]];
    for s in ALL {
        cases.push(vec![*s]);
        for t in ALL {
            cases.push(vec![*s, *t]);
        }
    }
    for c in cases {
        set(&mut a, &c);
        a.commit().unwrap();
        let marker = d.marker().unwrap();
        match d.answer() {
            Answer::Idle => assert_eq!(marker, b"idle\n", "{c:?}"),
            Answer::Busy { state, .. } => {
                assert_eq!(
                    marker,
                    format!("busy {}\n", busy::state_name(state)).as_bytes(),
                    "{c:?}"
                );
            }
            Answer::Unreadable(code) => panic!("{code} {c:?}"),
        }
    }
}

/// Each write of a commit made to fail in turn, going busy and going
/// idle: what is left on disk is never an idle marker beside a busy
/// state, and the commit fails only when the state was not written.
#[test]
fn a_failed_write_never_leaves_a_false_idle() {
    let transitions: &[(&[State], &[State])] = &[
        (&[State::Approved], &[State::Running]),
        (&[State::Running], &[State::Verifying]),
        (&[State::Verifying], &[State::Done]),
        (&[State::RollingBack], &[State::AwaitingReboot]),
        (&[State::AwaitingReboot], &[State::RolledBack]),
        (&[State::Done], &[State::Pending]),
    ];
    for (from, to) in transitions {
        for step in [Step::MarkerBefore, Step::State, Step::MarkerAfter] {
            let d = Dir::new("order");
            let mut a = d.open();
            set(&mut a, from);
            a.commit().unwrap();
            let before = std::fs::read(d.state_path()).unwrap();
            a.fail_at = Some(step);
            set(&mut a, to);
            let r = a.commit();
            let going_busy = to.iter().any(|s| busy::is_busy(*s));
            match step {
                // Written only when going busy; its failure refuses.
                Step::MarkerBefore if going_busy => {
                    assert_eq!(r, Err("state_write_failed"));
                    assert_eq!(std::fs::read(d.state_path()).unwrap(), before);
                }
                Step::MarkerBefore => assert_eq!(r, Ok(())),
                Step::State => {
                    assert_eq!(r, Err("state_write_failed"));
                    assert_eq!(std::fs::read(d.state_path()).unwrap(), before);
                }
                // The state is written; the commit stands.
                Step::MarkerAfter => {
                    assert_eq!(r, Ok(()));
                    assert!(a.marker_failing());
                }
            }
            let state_busy = d.answer().exit_code() == 1;
            let marker = d.marker().unwrap();
            assert!(
                !(state_busy && reads_idle(&marker)),
                "{from:?} -> {to:?} failing {step:?}: {}",
                String::from_utf8_lossy(&marker)
            );
            // The next commit, without a failure, puts it right.
            a.fail_at = None;
            a.commit().unwrap();
            assert!(!a.marker_failing());
            let want = Marker::of_exec(a.saved.exec.as_deref()).unwrap();
            assert_eq!(d.marker().unwrap(), want.bytes());
        }
    }
}

/// After every commit the marker is at least as new as the state file;
/// a failed write after the state leaves it older, which a reader takes
/// as unknown.
#[test]
fn the_marker_is_never_older_than_the_state_after_a_commit() {
    let d = Dir::new("mtime");
    let mut a = d.open();
    for states in [
        &[State::Pending][..],
        &[State::Pending],
        &[State::Running],
        &[State::Running],
        &[State::Verifying],
        &[State::Done],
        &[State::Done],
    ] {
        set(&mut a, states);
        a.commit().unwrap();
        assert!(
            marker_not_older(&d),
            "{states:?}: marker {} state {}",
            mtime_ns(&d.marker_path()),
            mtime_ns(&d.state_path())
        );
    }
    // Enough time for the file system's clock to move on.
    std::thread::sleep(std::time::Duration::from_millis(50));
    a.fail_at = Some(Step::MarkerAfter);
    set(&mut a, &[State::Done, State::Pending]);
    a.commit().unwrap();
    assert!(!marker_not_older(&d));
    assert_eq!(d.marker().as_deref(), Some(&b"idle\n"[..]));
    a.fail_at = None;
    a.commit().unwrap();
    assert!(marker_not_older(&d));
}

/// The marker before the state is skipped when this daemon already wrote
/// the same bytes; the one after is written every time.
#[test]
fn unchanged_busy_is_not_written_twice_before_the_state() {
    let d = Dir::new("skip");
    let mut a = d.open();
    set(&mut a, &[State::Running]);
    a.commit().unwrap();
    // The write before would fail, but is not needed: same bytes.
    a.fail_at = Some(Step::MarkerBefore);
    set(&mut a, &[State::Running]);
    assert_eq!(a.commit(), Ok(()));
    // Another busy word is needed, and its failure refuses.
    set(&mut a, &[State::Verifying]);
    assert_eq!(a.commit(), Err("state_write_failed"));
    assert_eq!(d.marker().as_deref(), Some(&b"busy running\n"[..]));
    // After a failed write the content is unknown: written again.
    a.fail_at = None;
    a.commit().unwrap();
    a.fail_at = Some(Step::MarkerAfter);
    set(&mut a, &[State::Verifying]);
    a.commit().unwrap();
    a.fail_at = Some(Step::MarkerBefore);
    assert_eq!(a.commit(), Err("state_write_failed"));
}

/// The daemon writes the marker at start, after the restore, also when
/// the package removed it.
#[test]
fn the_marker_is_written_at_start() {
    let e = crate::tests::env("marker-start");
    let marker = e.root.join("state").join(MARKER_NAME);
    let d = e.start();
    assert_eq!(std::fs::read(&marker).unwrap(), b"idle\n");
    crate::verify_tests::verifying_on(&e, &d);
    assert_eq!(std::fs::read(&marker).unwrap(), b"busy verifying\n");
    d.stop().unwrap();
    assert_eq!(std::fs::read(&marker).unwrap(), b"busy verifying\n");
    // As the package's configure does.
    std::fs::remove_file(&marker).unwrap();
    let d = e.start();
    assert_eq!(std::fs::read(&marker).unwrap(), b"busy verifying\n");
    let mode = std::fs::metadata(&marker).unwrap().mode();
    assert_eq!(mode & 0o777, MARKER_MODE);
    assert!(not_older(&marker, &e.state_path()));
    d.stop().unwrap();
}

#[test]
fn busy_refuses_as_root() {
    assert_eq!(busy::may_run(Some(0)), Err("busy_as_root"));
    assert_eq!(
        busy::AS_ROOT_LINE,
        "busy_as_root: refused: --busy must not run as root; read /var/lib/pezate-exec/busy"
    );
    // Not 0, 1 or 2, which are `--busy`'s answers.
    assert_eq!(busy::AS_ROOT_EXIT, 3);
    for a in [
        Answer::Idle,
        Answer::Unreadable("state_link"),
        Answer::Busy {
            plan_id: "pp-1".into(),
            state: State::Running,
        },
    ] {
        assert_ne!(a.exit_code(), busy::AS_ROOT_EXIT);
    }
    // An effective uid that cannot be read is refused too.
    assert_eq!(busy::may_run(None), Err("busy_as_root"));
    for uid in [1, 999, 65_534, u32::MAX] {
        assert_eq!(busy::may_run(Some(uid)), Ok(()), "{uid}");
    }
}

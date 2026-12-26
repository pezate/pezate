// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Tests of the real update against a fake PackageKit transaction.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;
use std::time::Duration;

use pezate_exec::{Change, Resolution};

use super::*;
use crate::packagekit::{Prepared, INFO_INSTALLING, INFO_UPDATING};

const OPENSSL_ID: &str = "openssl;3.0.2-0ubuntu1.1;amd64;ubuntu-jammy-security";
const LIBSSL_ID: &str = "libssl3;3.0.2-0ubuntu1.1;amd64;ubuntu-jammy-security";

fn s(x: &str) -> String {
    x.to_string()
}

fn change(name: &str, from: Option<&str>, to: &str) -> Change {
    Change {
        name: s(name),
        arch: s("amd64"),
        from: from.map(s),
        to: Some(s(to)),
        origin: None,
        files: None,
    }
}

/// openssl upgraded (asked for), libssl3 upgraded and libnew1 installed
/// (dependencies).
fn prepared() -> Prepared {
    Prepared {
        resolution: Resolution {
            changes: vec![
                change("libnew1", None, "2.0-1"),
                change("libssl3", Some("3.0.2-0ubuntu1"), "3.0.2-0ubuntu1.1"),
                change("openssl", Some("3.0.2-0ubuntu1"), "3.0.2-0ubuntu1.1"),
            ],
            pins_by_pattern: false,
        },
        package_ids: vec![s(OPENSSL_ID)],
    }
}

fn pkg(info: u32, id: &str) -> Event {
    Event::Package { info, id: s(id) }
}

/// A transaction that hands out a script of events, then nothing (time
/// passes by each wait). A cancel queues `after_cancel`.
#[derive(Default)]
struct Fake {
    script: VecDeque<Event>,
    after_cancel: VecDeque<Event>,
    clock: Duration,
    starts: Vec<(u64, Vec<String>)>,
    cancels: u32,
    start_error: Option<&'static str>,
    /// Run when the update starts (a maintainer script, say).
    on_start: Option<Box<dyn FnMut()>>,
    /// How many lock checks answer "held" before one answers "free".
    held_polls: u32,
    /// Every lock check answers "held".
    held_forever: bool,
    /// Every lock check fails with this code.
    lock_error: Option<&'static str>,
    /// The clock at each lock check.
    lock_checks: Vec<Duration>,
    /// How many times the wait slept.
    sleeps: u32,
}

impl Fake {
    fn with(script: Vec<Event>) -> Fake {
        Fake {
            script: script.into(),
            after_cancel: vec![Event::Finished(EXIT_CANCELLED)].into(),
            ..Fake::default()
        }
    }
}

impl Transaction for Fake {
    fn start(&mut self, flags: u64, ids: &[String]) -> Result<(), PkError> {
        self.starts.push((flags, ids.to_vec()));
        if let Some(c) = self.start_error {
            return Err(err(c));
        }
        if let Some(f) = self.on_start.as_mut() {
            f();
        }
        Ok(())
    }
    fn next_event(&mut self, wait: Duration) -> Result<Option<Event>, PkError> {
        match self.script.pop_front() {
            Some(ev) => Ok(Some(ev)),
            None => {
                self.clock += wait;
                Ok(None)
            }
        }
    }
    fn cancel(&mut self) -> Result<(), PkError> {
        self.cancels += 1;
        let more = std::mem::take(&mut self.after_cancel);
        self.script.extend(more);
        Ok(())
    }
    fn elapsed(&self) -> Duration {
        self.clock
    }
    fn package_locked(&mut self) -> Result<bool, PkError> {
        self.lock_checks.push(self.clock);
        if let Some(c) = self.lock_error {
            return Err(err(c));
        }
        if self.held_forever {
            return Ok(true);
        }
        if self.held_polls > 0 {
            self.held_polls -= 1;
            return Ok(true);
        }
        Ok(false)
    }
    fn sleep(&mut self, d: Duration) {
        self.sleeps += 1;
        self.clock += d;
    }
}

impl Fake {
    /// Whether a lock is held now, without counting a check: what the
    /// executor would find if it read the package state back now.
    fn still_held(&self) -> bool {
        self.held_forever || self.held_polls > 0 || self.lock_error.is_some()
    }
}

fn code(o: &Outcome) -> &'static str {
    o.result.as_ref().map(|()| "ok").unwrap_or_else(|e| e.code)
}

fn success_script() -> Vec<Event> {
    vec![
        pkg(10, OPENSSL_ID),
        pkg(10, LIBSSL_ID),
        pkg(INFO_INSTALLING, "libnew1;2.0-1;amd64;ubuntu-jammy-security"),
        pkg(INFO_UPDATING | (8 << 16), LIBSSL_ID),
        pkg(INFO_UPDATING, OPENSSL_ID),
        // The old version going away.
        pkg(14, "openssl;3.0.2-0ubuntu1;amd64;installed"),
        pkg(18, OPENSSL_ID),
        Event::RequireRestart(2),
        Event::RequireRestart(6),
        Event::RequireRestart(4),
        Event::Finished(EXIT_SUCCESS),
    ]
}

#[test]
fn success_sends_only_trusted_once_with_the_prepared_ids() {
    let mut tx = Fake::with(success_script());
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(code(&o), "ok");
    assert!(o.started && o.settled && !o.cancel_asked);
    assert_eq!(o.settle_wait, None);
    assert!(tx.lock_checks.is_empty(), "no wait after a success");
    assert_eq!(tx.sleeps, 0);
    assert_eq!(o.packages_seen, 7);
    assert_eq!(o.restart, Some("security-system"));
    assert_eq!(tx.starts, vec![(FLAGS_ONLY_TRUSTED, vec![s(OPENSSL_ID)])]);
    assert_eq!(FLAGS_ONLY_TRUSTED, 2, "only-trusted, never simulate (4)");
    assert_eq!(tx.cancels, 0);
}

#[test]
fn the_required_signals_stop_and_cancel() {
    for (ev, want) in [
        (Event::RepoSignatureRequired, "repo_signature_required"),
        (Event::EulaRequired, "eula_required"),
        (Event::MediaChangeRequired, "media_change_required"),
    ] {
        let mut tx = Fake::with(vec![pkg(10, OPENSSL_ID), ev.clone()]);
        let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
        assert_eq!(code(&o), want, "{ev:?}");
        assert!(o.cancel_asked && o.settled, "{ev:?}");
        assert_eq!(tx.cancels, 1);
        assert_eq!(tx.starts.len(), 1, "never sent again");
        // Even if PackageKit then says success, the stop stands.
        let mut tx = Fake::with(vec![ev.clone(), Event::Finished(EXIT_SUCCESS)]);
        tx.after_cancel.clear();
        assert_eq!(code(&apply(&mut tx, &prepared(), APPLY_DEADLINE)), want);
    }
    // The same, told only by the exit code.
    for (exit, want) in [
        (4, "repo_signature_required"),
        (5, "eula_required"),
        (7, "media_change_required"),
        (8, "untrusted_package"),
    ] {
        let mut tx = Fake::with(vec![Event::Finished(exit)]);
        let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
        assert_eq!(code(&o), want);
        assert_eq!(tx.starts.len(), 1);
    }
}

#[test]
fn an_untrusted_package_stops() {
    let mut tx = Fake::with(vec![pkg(23, LIBSSL_ID), pkg(INFO_UPDATING, OPENSSL_ID)]);
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(code(&o), "untrusted_package");
    assert_eq!(tx.cancels, 1);
    // A missing signature told by an error code is a stop too.
    let mut tx = Fake::with(vec![Event::ErrorCode(31), Event::Finished(2)]);
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(code(&o), "pk_signature_problem");
    assert_eq!(tx.starts.len(), 1);
}

#[test]
fn no_retry_without_only_trusted() {
    // Whatever goes wrong, there is exactly one UpdatePackages, and it has
    // only-trusted.
    let scripts: Vec<Vec<Event>> = vec![
        vec![Event::Finished(8)],
        vec![Event::ErrorCode(51), Event::Finished(2)],
        vec![pkg(23, OPENSSL_ID)],
        vec![Event::RepoSignatureRequired],
        vec![Event::OwnerChanged],
        vec![Event::Finished(2)],
    ];
    for sc in scripts {
        let mut tx = Fake::with(sc.clone());
        let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
        assert!(o.result.is_err(), "{sc:?}");
        assert_eq!(tx.starts.len(), 1, "{sc:?}");
        assert_eq!(tx.starts[0].0, FLAGS_ONLY_TRUSTED);
    }
    let mut tx = Fake::with(vec![]);
    tx.start_error = Some("packagekit_call_failed");
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(code(&o), "packagekit_call_failed");
    assert_eq!(tx.starts.len(), 1);
}

#[test]
fn package_id_mismatch_before_sending() {
    let mut cases: Vec<(Prepared, &str)> = Vec::new();
    let mut p = prepared();
    p.package_ids = vec![s("openssl;3.0.2-0ubuntu1.2;amd64;x")];
    cases.push((p, "package_id_mismatch"));
    let mut p = prepared();
    p.package_ids = vec![s("openssl;3.0.2-0ubuntu1.1;i386;x")];
    cases.push((p, "package_id_mismatch"));
    let mut p = prepared();
    p.package_ids = vec![s("curl;8.0-1;amd64;x")];
    cases.push((p, "package_id_mismatch"));
    // A dependency being installed is not an upgrade to ask for.
    let mut p = prepared();
    p.package_ids = vec![s("libnew1;2.0-1;amd64;x")];
    cases.push((p, "package_id_mismatch"));
    let mut p = prepared();
    p.package_ids = vec![s(OPENSSL_ID), s("openssl;3.0.2-0ubuntu1.1;amd64;other")];
    cases.push((p, "package_id_mismatch"));
    let mut p = prepared();
    p.package_ids = vec![];
    cases.push((p, "package_id_mismatch"));
    let mut p = prepared();
    p.package_ids = vec![s("openssl;3.0.2;amd64")];
    cases.push((p, "bad_package_id"));
    for (p, want) in cases {
        let mut tx = Fake::with(success_script());
        let o = apply(&mut tx, &p, APPLY_DEADLINE);
        assert_eq!(code(&o), want, "{:?}", p.package_ids);
        assert!(!o.started);
        assert!(tx.starts.is_empty(), "nothing sent");
    }
}

#[test]
fn package_id_mismatch_while_running() {
    for (ev, want) in [
        (
            pkg(INFO_UPDATING, "openssl;3.0.2-0ubuntu1.2;amd64;x"),
            "package_id_mismatch",
        ),
        (
            pkg(INFO_INSTALLING, "curl;8.0-1;amd64;x"),
            "unexpected_package",
        ),
        (
            pkg(INFO_UPDATING, "openssl;3.0.2-0ubuntu1.1;i386;x"),
            "unexpected_package",
        ),
        (pkg(20, "libssl3;3.0.1-1;amd64;x"), "downgrade_in_apply"),
        (pkg(19, LIBSSL_ID), "downgrade_in_apply"),
        (pkg(2, OPENSSL_ID), "unexpected_info"),
        (pkg(INFO_UPDATING, "openssl;1.0;amd64"), "bad_package_id"),
        (Event::Unexpected, "unexpected_signal"),
    ] {
        let mut tx = Fake::with(vec![pkg(10, OPENSSL_ID), ev.clone()]);
        let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
        assert_eq!(code(&o), want, "{ev:?}");
        assert_eq!(tx.cancels, 1, "{ev:?}");
        assert!(o.settled, "finished after the cancel");
    }
}

#[test]
fn owner_changed_during_apply_stops_without_retry() {
    let mut tx = Fake::with(vec![
        pkg(INFO_UPDATING, OPENSSL_ID),
        Event::OwnerChanged,
        // Whatever a new owner might say later is not read.
        Event::Finished(EXIT_SUCCESS),
    ]);
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(code(&o), OWNER_CHANGED_DURING_APPLY);
    assert!(o.started && !o.settled);
    assert_eq!(tx.starts.len(), 1);
    assert_eq!(tx.cancels, 0, "the owner that ran it is gone");
}

#[test]
fn timeout_cancels_and_waits_a_while() {
    // Silence: the deadline passes, a cancel is asked, PackageKit finishes.
    let mut tx = Fake::with(vec![pkg(10, OPENSSL_ID)]);
    let o = apply(&mut tx, &prepared(), Duration::from_secs(5));
    assert_eq!(code(&o), "apply_timeout");
    assert!(o.cancel_asked && o.settled);
    assert_eq!(tx.cancels, 1);
    assert!(tx.clock >= Duration::from_secs(5));
    // Not even the cancel is answered: give up after the grace, unsettled.
    let mut tx = Fake::with(vec![]);
    tx.after_cancel.clear();
    let o = apply(&mut tx, &prepared(), Duration::from_secs(5));
    assert_eq!(code(&o), "apply_timeout");
    assert!(o.cancel_asked && !o.settled);
    assert_eq!(tx.cancels, 1);
    assert!(tx.clock >= Duration::from_secs(5) + CANCEL_GRACE);
    assert!(tx.clock < Duration::from_secs(5) + CANCEL_GRACE + Duration::from_secs(2));
    // A stop that is never answered gives up the same way.
    let mut tx = Fake::with(vec![Event::EulaRequired]);
    tx.after_cancel.clear();
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(code(&o), "eula_required");
    assert!(!o.settled);
    assert!(tx.clock <= CANCEL_GRACE + Duration::from_secs(1));
}

#[test]
fn exit_and_error_codes() {
    assert_eq!(exit_result(1, None), Ok(()));
    assert_eq!(exit_result(1, Some(46)).unwrap_err().code, "pk_no_space");
    assert_eq!(exit_result(2, Some(26)).unwrap_err().code, "pk_locked");
    assert_eq!(exit_result(2, None).unwrap_err().code, "packagekit_failed");
    assert_eq!(exit_result(3, None).unwrap_err().code, "apply_cancelled");
    assert_eq!(exit_result(6, None).unwrap_err().code, "packagekit_killed");
    assert_eq!(exit_result(99, None).unwrap_err().code, "packagekit_failed");
    assert_eq!(error_code(999), "pk_error");
    let mut tx = Fake::with(vec![Event::Destroy]);
    assert_eq!(
        code(&apply(&mut tx, &prepared(), APPLY_DEADLINE)),
        "transaction_destroyed"
    );
}

#[test]
fn the_prepared_resolution_must_be_the_one_applied() {
    let p = prepared();
    let mut slot = Some(p.clone());
    assert_eq!(take_matching(&mut slot, &p.resolution).unwrap(), p);
    assert!(slot.is_none(), "taken once");
    assert_eq!(
        take_matching(&mut slot, &p.resolution).unwrap_err().code,
        "resolution_not_checked"
    );
    let mut other = p.resolution.clone();
    other.changes.pop();
    let mut slot = Some(p.clone());
    assert_eq!(
        take_matching(&mut slot, &other).unwrap_err().code,
        "resolution_not_checked"
    );
    assert!(slot.is_none(), "a mismatch drops it too");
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
    let d = std::env::temp_dir().join(format!("pezate-pkapply-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    TmpDir(d)
}

#[test]
fn symlink_difference_is_recorded() {
    let d = tmp("links");
    let sys = d.join("system");
    std::fs::create_dir_all(sys.join("multi-user.target.wants")).unwrap();
    let roots = vec![sys.clone()];
    let mut tx = Fake::with(success_script());
    let wants = sys.join("multi-user.target.wants");
    // What a postinst could do as root while dpkg runs.
    tx.on_start = Some(Box::new(move || {
        std::os::unix::fs::symlink(
            "/usr/lib/systemd/system/newd.service",
            wants.join("newd.service"),
        )
        .unwrap();
    }));
    let r = apply_with_links(&mut tx, &prepared(), APPLY_DEADLINE, &roots);
    assert_eq!(code(&r.outcome), "ok");
    assert_eq!(r.unit_scan, Ok(()));
    assert_eq!(r.unit_changes_total, 1);
    let c = &r.unit_changes[0];
    assert_eq!(c.kind.as_str(), "added");
    assert_eq!(c.what, "enablement");
    assert!(c.path.ends_with("/multi-user.target.wants/newd.service"));
    assert_eq!(
        c.after.as_deref(),
        Some("link:/usr/lib/systemd/system/newd.service")
    );

    // Recorded when the apply fails too.
    let mut tx = Fake::with(vec![Event::Finished(2)]);
    let mask = sys.join("apparmor.service");
    tx.on_start = Some(Box::new(move || {
        std::os::unix::fs::symlink("/dev/null", &mask).unwrap();
    }));
    let r = apply_with_links(&mut tx, &prepared(), APPLY_DEADLINE, &roots);
    assert_eq!(code(&r.outcome), "packagekit_failed");
    assert_eq!(r.unit_changes_total, 1);
    assert_eq!(r.unit_changes[0].what, "mask");

    // Capped, with the total kept.
    let mut tx = Fake::with(success_script());
    let w = sys.join("multi-user.target.wants");
    tx.on_start = Some(Box::new(move || {
        for i in 0..40 {
            std::os::unix::fs::symlink("/x", w.join(format!("u{i}.service"))).unwrap();
        }
    }));
    let r = apply_with_links(&mut tx, &prepared(), APPLY_DEADLINE, &roots);
    assert_eq!(r.unit_changes_total, 40);
    assert_eq!(r.unit_changes.len(), crate::unit_links::MAX_REPORTED);

    // A walk that cannot be done before means nothing is sent.
    let link_root = d.join("link-root");
    std::os::unix::fs::symlink(&sys, &link_root).unwrap();
    let mut tx = Fake::with(success_script());
    let r = apply_with_links(&mut tx, &prepared(), APPLY_DEADLINE, &[link_root]);
    assert_eq!(code(&r.outcome), "unit_dir_not_directory");
    assert!(!r.outcome.started);
    assert!(tx.starts.is_empty());
}

/// The apt backend can answer a `Cancel` with `Finished(cancelled)` while
/// dpkg still runs: settled only once the locks are free.
#[test]
fn a_cancel_finished_while_dpkg_holds_the_lock_waits_for_it() {
    let mut tx = Fake::with(vec![pkg(10, OPENSSL_ID), Event::EulaRequired]);
    tx.held_polls = 3;
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(code(&o), "eula_required");
    assert!(o.cancel_asked && o.settled);
    assert_eq!(o.settle_wait, Some(SETTLE_FREE));
    // Held three times, free the fourth: three sleeps of one poll each.
    assert_eq!(tx.lock_checks.len(), 4);
    assert_eq!(tx.sleeps, 3);
    assert_eq!(tx.lock_checks[3] - tx.lock_checks[0], SETTLE_POLL * 3);
    // apply returned (and the package state may be read back) only once
    // the lock was free.
    assert!(!tx.still_held());
    assert_eq!(tx.cancels, 1);
}

#[test]
fn a_cancel_finished_with_the_lock_free_settles_at_once() {
    let mut tx = Fake::with(vec![pkg(10, OPENSSL_ID), Event::EulaRequired]);
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(code(&o), "eula_required");
    assert!(o.settled);
    assert_eq!(o.settle_wait, Some(SETTLE_FREE));
    assert_eq!(tx.lock_checks.len(), 1, "one look, no sleep");
    assert_eq!(tx.sleeps, 0);
    // The same for any exit other than success, and for a `Destroy`.
    for sc in [
        vec![Event::Finished(EXIT_CANCELLED)],
        vec![Event::Finished(2)],
        vec![Event::ErrorCode(46), Event::Finished(EXIT_SUCCESS)],
        vec![Event::Destroy],
    ] {
        let mut tx = Fake::with(sc.clone());
        tx.held_polls = 1;
        let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
        assert!(o.result.is_err(), "{sc:?}");
        assert!(o.settled, "{sc:?}");
        assert_eq!(o.settle_wait, Some(SETTLE_FREE), "{sc:?}");
        assert_eq!(tx.lock_checks.len(), 2, "{sc:?}");
    }
}

#[test]
fn a_lock_held_past_the_wait_is_not_settled() {
    let mut tx = Fake::with(vec![Event::Finished(EXIT_CANCELLED)]);
    tx.held_forever = true;
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(code(&o), "apply_cancelled", "the stop's code is kept");
    assert!(o.started && !o.settled);
    assert_eq!(o.settle_wait, Some(SETTLE_WAIT_TIMEOUT));
    assert_eq!(SETTLE_WAIT_TIMEOUT, "apply_settle_timeout");
    let polls = SETTLE_WAIT.as_secs() / SETTLE_POLL.as_secs() + 1;
    assert_eq!(tx.lock_checks.len() as u64, polls);
    assert_eq!(*tx.lock_checks.last().unwrap(), SETTLE_WAIT);
    // A check that cannot tell counts as held.
    let mut tx = Fake::with(vec![Event::Finished(2)]);
    tx.lock_error = Some("proc_locks_unreadable");
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert!(!o.settled);
    assert_eq!(o.settle_wait, Some(SETTLE_WAIT_TIMEOUT));
    // Bounded by the number of polls even when the clock does not move.
    struct Frozen(Fake);
    impl Transaction for Frozen {
        fn start(&mut self, f: u64, ids: &[String]) -> Result<(), PkError> {
            self.0.start(f, ids)
        }
        fn next_event(&mut self, w: Duration) -> Result<Option<Event>, PkError> {
            self.0.next_event(w)
        }
        fn cancel(&mut self) -> Result<(), PkError> {
            self.0.cancel()
        }
        fn elapsed(&self) -> Duration {
            Duration::ZERO
        }
        fn package_locked(&mut self) -> Result<bool, PkError> {
            self.0.package_locked()
        }
        fn sleep(&mut self, _d: Duration) {
            self.0.sleeps += 1;
        }
    }
    let mut f = Fake::with(vec![Event::Finished(EXIT_CANCELLED)]);
    f.held_forever = true;
    let mut tx = Frozen(f);
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert_eq!(o.settle_wait, Some(SETTLE_WAIT_TIMEOUT));
    assert_eq!(tx.0.lock_checks.len() as u64, polls);
}

#[test]
fn no_finished_means_no_lock_wait_here() {
    // Unsettled already: the executor waits, as before.
    let mut tx = Fake::with(vec![Event::OwnerChanged]);
    tx.held_forever = true;
    let o = apply(&mut tx, &prepared(), APPLY_DEADLINE);
    assert!(!o.settled);
    assert_eq!(o.settle_wait, None);
    assert!(tx.lock_checks.is_empty());
    let mut tx = Fake::with(vec![]);
    tx.after_cancel.clear();
    let o = apply(&mut tx, &prepared(), Duration::from_secs(5));
    assert!(!o.settled);
    assert_eq!(o.settle_wait, None);
    assert!(tx.lock_checks.is_empty());
}

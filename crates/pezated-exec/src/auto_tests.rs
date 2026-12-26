// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Automatic approval as the daemon sees it: the audit events and
//! notifications of the executor's saves, the policy read from the
//! configuration directory, and `status`.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;

use serde_json::{json, Value};

use crate::event_kind;
use crate::tests::{env, status, submit, wait_for, write_polkit_applied, Key};
use crate::view::{diff_noted, Ctx, View};
use pezate_plan_model::notify::Kind;

const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const POLICY: &str = "sha256:5555555555555555555555555555555555555555555555555555555555555555";

fn view(plans: Vec<Value>) -> View {
    View::parse(&serde_json::to_vec(&json!({"plans": plans})).unwrap()).unwrap()
}

fn auto(post_check: Option<&str>) -> Value {
    json!({
        "policy_sha256": POLICY,
        "policy_id": "0123456789abcdef0123456789abcdef",
        "not_after": "2026-12-20T00:00:00Z",
        "decided_at": "2026-11-29T00:00:00Z",
        "protection_level": "PL0",
        "facts_sha256": POLICY,
        "packages": [{"name": "openssl", "source": "openssl", "version": "3.0.13-0ubuntu3.2", "arch": "amd64"}],
        "count_24h": 0,
        "post_check": post_check,
    })
}

fn plan(state: &str, more: Value) -> Value {
    let mut p =
        json!({"proc": {"plan_id": "pp-1", "steps": []}, "plan_hash": HASH, "state": state});
    p.as_object_mut()
        .unwrap()
        .extend(more.as_object().unwrap().clone());
    p
}

fn names(old: &View, new: &View) -> (Vec<&'static str>, Vec<Kind>, Vec<(&'static str, Value)>) {
    let (events, notes) = diff_noted(old, new, &Ctx::new("run"));
    let names = events.iter().map(|(n, _)| *n).collect();
    let kinds = notes.iter().map(|(_, n)| n.kind).collect();
    (names, kinds, events)
}

#[test]
fn each_step_of_an_automatic_plan_is_logged() {
    let pending = view(vec![plan("pending", json!({}))]);
    // Approved automatically: the event, then the state change, and its
    // notification.
    let approved = view(vec![plan("approved", json!({"auto": auto(None)}))]);
    let (n, k, ev) = names(&pending, &approved);
    assert_eq!(n, [event_kind::AUTO_APPROVED, event_kind::STATE_CHANGED]);
    assert_eq!(k, [Kind::AutoApproved]);
    assert_eq!(ev[0].1["packages"][0]["source"], "openssl");
    assert_eq!(ev[0].1["policy_sha256"], POLICY);
    // Enters running: the count of the daily cap.
    let running = view(vec![plan("running", json!({"auto": auto(None)}))]);
    let (n, _, _) = names(&approved, &running);
    assert_eq!(
        n,
        [event_kind::AUTO_APPLY_STARTED, event_kind::STATE_CHANGED]
    );
    // The check after the apply failed, and the plan rolls back: stopped.
    let failed = view(vec![plan(
        "rolling_back",
        json!({"auto": auto(Some("installed_versions")), "failure": "auto_post_check_failed"}),
    )]);
    let (n, k, ev) = names(&running, &failed);
    assert_eq!(
        n,
        [
            event_kind::AUTO_POST_CHECK,
            event_kind::AUTO_STOPPED,
            event_kind::STATE_CHANGED
        ]
    );
    assert_eq!(ev[0].1["result"], "auto_post_check_failed");
    assert_eq!(ev[0].1["detail"], "installed_versions");
    assert_eq!(ev[1].1["code"], "auto_post_check_failed");
    assert!(k.contains(&Kind::AutoApprovalOff));
    // Verifying to done: no stop.
    let verifying = view(vec![plan("verifying", json!({"auto": auto(Some("ok"))}))]);
    let done = view(vec![plan("done", json!({"auto": auto(Some("ok"))}))]);
    let (n, _, _) = names(&verifying, &done);
    assert_eq!(n, [event_kind::STATE_CHANGED]);
}

#[test]
fn a_plan_kept_for_a_person_says_why_once() {
    let pending = view(vec![plan("pending", json!({}))]);
    let note = |kind: &str| json!({"auto_note": {"kind": kind, "code": "auto_data_package", "detail": "postgresql-16", "at": "2026-11-29T00:00:00Z"}});
    let kept = view(vec![plan("pending", note("not_eligible"))]);
    let (n, k, ev) = names(&pending, &kept);
    assert_eq!(n, [event_kind::AUTO_NOT_ELIGIBLE]);
    assert!(k.is_empty());
    assert_eq!(ev[0].1["detail"], "postgresql-16");
    assert!(names(&kept, &kept).0.is_empty());
    // Withdrawn before step 0.
    let approved = view(vec![plan("approved", json!({"auto": auto(None)}))]);
    let back = view(vec![plan("pending", note("withdrawn"))]);
    let (n, _, _) = names(&approved, &back);
    assert_eq!(n, [event_kind::AUTO_WITHDRAWN, event_kind::STATE_CHANGED]);
}

// ---------------------------------------------------------------- daemon

const AUTO_PL0: &str =
    "[host]\nprotection_level = \"PL0\"\n\n[approval]\nmode = \"auto-low-risk\"\n\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n";

fn write(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
}

fn write_policy(etc: &std::path::Path, key: &Key, host_id: &str) {
    write_policy_at(etc, key, host_id, "abcdefabcdefabcdefabcdefabcdefab", 1);
}

/// A policy with the id `id`, issued `after` seconds after the fake
/// host's clock began.
fn write_policy_at(etc: &std::path::Path, key: &Key, host_id: &str, id: &str, after: i64) {
    let dir = etc.join(crate::auto_policy::POLICY_DIR);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    // The fake host's clock: issued just after the chain began.
    let now = pezate_ipc::utc::parse(crate::tests::CLOCK).unwrap();
    let p = pezate_approval::policy::Policy {
        schema: pezate_approval::policy::SCHEMA.into(),
        policy_id: id.into(),
        mode: pezate_approval::policy::MODE.into(),
        enabled: true,
        host_id: host_id.into(),
        protection_level: "PL0".into(),
        restore_backend: "snapper".into(),
        issued_at: pezate_ipc::utc::format(now + after),
        not_after: pezate_ipc::utc::format(now + 7 * 24 * 3600),
    };
    let bytes = pezate_approval::policy::to_bytes(&p).unwrap();
    write(&dir.join(crate::auto_policy::POLICY_FILE), &bytes);
    write(
        &dir.join(crate::auto_policy::SIGNATURE_FILE),
        key.sign_policy(&bytes).as_bytes(),
    );
}

#[test]
fn the_daemon_reads_the_policy_and_keeps_every_plan_for_a_person_without_a_gate() {
    let e = env("auto");
    let etc = e.root.join("etc");
    write(&etc.join("pezate.toml"), AUTO_PL0.as_bytes());
    write_polkit_applied(&etc, AUTO_PL0.as_bytes());
    let d = e.start();
    // No policy yet: manual, and why.
    let a = status(&d).auto_approval.unwrap();
    assert!(!a.in_force);
    assert_eq!(a.code.as_deref(), Some(pezate_exec::auto::POLICY_MISSING));
    write_policy(&etc, &e.key, &status(&d).host_id);
    submit(&d, "pp-1", "openssl");
    wait_for("decided", || {
        e.log_lines()
            .iter()
            .any(|l| l["event"] == event_kind::AUTO_NOT_ELIGIBLE)
    });
    let a = status(&d).auto_approval.unwrap();
    assert!(a.in_force, "{a:?}");
    assert_eq!((a.count_24h, a.max_24h), (0, 3));
    let lines = e.log_lines();
    let ev = |k: &str| {
        lines
            .iter()
            .filter(|l| l["event"] == k)
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        ev(event_kind::AUTO_POLICY_REFUSED)[0]["data"]["code"],
        "policy_missing"
    );
    assert_eq!(
        ev(event_kind::AUTO_POLICY_LOADED)[0]["data"]["signer_fingerprint"],
        e.key.fingerprint()
    );
    // Until the security gate exists, nothing is approved automatically.
    assert_eq!(
        ev(event_kind::AUTO_NOT_ELIGIBLE)[0]["data"]["code"],
        pezate_exec::auto::AUTO_NOT_SECURITY_ORIGIN
    );
    assert_eq!(
        crate::tests::state_of(&d, "pp-1"),
        Some(pezate_ipc::State::Pending)
    );
    d.stop().unwrap();
}

#[test]
fn a_plan_approved_automatically_is_listed_so() {
    let at = json!({"approved_at": "2026-11-29T00:00:00Z"});
    let mut automatic = at.clone();
    automatic["auto"] = auto(None);
    let v = view(vec![
        plan("approved", automatic),
        plan("approved", at),
        plan("pending", json!({})),
    ]);
    let by: Vec<Option<String>> = v.listed().into_iter().map(|p| p.approved_by).collect();
    assert_eq!(
        by,
        [
            Some(pezate_ipc::APPROVED_AUTOMATICALLY.to_string()),
            Some(pezate_ipc::APPROVED_BY_SIGNATURE.to_string()),
            None
        ]
    );
}

/// `status` shows a policy installed after the start, and one that ended
/// since, without a plan: the daemon reads it again from time to time.
#[test]
fn status_follows_the_policy_without_a_plan() {
    let e = env("auto-reread");
    let etc = e.root.join("etc");
    write(&etc.join("pezate.toml"), AUTO_PL0.as_bytes());
    write_polkit_applied(&etc, AUTO_PL0.as_bytes());
    let d = e.start();
    let a = status(&d).auto_approval.unwrap();
    assert_eq!(a.code.as_deref(), Some(pezate_exec::auto::POLICY_MISSING));
    let first_read = a.read_at.clone().unwrap();
    write_policy(&etc, &e.key, &status(&d).host_id);
    let step = crate::dhost::AUTO_REREAD_SECS + 1;
    e.seen.lock().unwrap().clock += step;
    wait_for("in force", || {
        status(&d).auto_approval.is_some_and(|a| a.in_force)
    });
    let a = status(&d).auto_approval.unwrap();
    // No security-update gate is installed in this test (the daemon's
    // tests keep `NotYet`): the status says so, and `pezate status` never
    // says automatic approval is on.
    assert!(!a.gate_ready);
    assert!(a.read_at.unwrap() > first_read);
    assert!(a.not_after.is_some());
    // Past its end: expired, again without a plan.
    e.seen.lock().unwrap().clock += 8 * 24 * 3600;
    wait_for("expired", || {
        status(&d).auto_approval.is_some_and(|a| {
            !a.in_force && a.code.as_deref() == Some(pezate_exec::auto::POLICY_EXPIRED)
        })
    });
    d.stop().unwrap();
}

/// A stop is shown at once: not in force, even before the policy is
/// read again.
#[test]
fn status_is_not_in_force_while_stopped() {
    use pezate_ipc::PlanRequest;
    let e = env("auto-stopped");
    let etc = e.root.join("etc");
    write(&etc.join("pezate.toml"), AUTO_PL0.as_bytes());
    write_polkit_applied(&etc, AUTO_PL0.as_bytes());
    let d = e.start();
    let host = status(&d).host_id;
    write_policy(&etc, &e.key, &host);
    e.seen.lock().unwrap().clock += crate::dhost::AUTO_REREAD_SECS + 1;
    wait_for("in force", || {
        status(&d).auto_approval.is_some_and(|a| a.in_force)
    });
    // The planner's chain restarts: stopped. Only submitted, so the
    // policy is not read again for a decision.
    for (id, genesis) in [
        (
            "pp-1",
            "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        ),
        (
            "pp-2",
            "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        ),
    ] {
        let bytes = crate::tests::procedure(&host, id, "openssl");
        let _: pezate_ipc::Empty = crate::tests::call(
            &d,
            crate::server::Kind::Plan,
            &PlanRequest::Submit {
                plan: String::from_utf8(bytes).unwrap(),
                planner_audit_head: crate::tests::HEAD.into(),
                scripts: vec![],
                config_sha256: None,
                planner_audit_genesis: Some(genesis.into()),
            },
        )
        .unwrap();
    }
    assert!(e
        .log_lines()
        .iter()
        .any(|l| l["event"] == event_kind::AUDIT_CHAIN_RESTARTED));
    let a = status(&d).auto_approval.unwrap();
    assert!(!a.in_force, "{a:?}");
    assert_eq!(a.code.as_deref(), Some(pezate_exec::auto::AUTO_STOPPED));
    assert_eq!(a.not_after, None);
    d.stop().unwrap();
}

/// The `auto_approved` event records each `.deb`'s SHA-256, the gate's
/// native architecture and the gpgv home entries left unremoved.
#[test]
fn the_gates_records_are_in_the_approved_event() {
    let mut a = auto(None);
    a["packages"][0]["sha256"] = json!("d".repeat(64));
    a["native_arch"] = json!("amd64");
    a["homedir_leftovers"] = json!(2);
    let pending = view(vec![plan("pending", json!({}))]);
    let approved = view(vec![plan("approved", json!({ "auto": a }))]);
    let (n, _, ev) = names(&pending, &approved);
    assert_eq!(n[0], event_kind::AUTO_APPROVED);
    assert_eq!(ev[0].1["packages"][0]["sha256"], "d".repeat(64));
    assert_eq!(ev[0].1["native_arch"], "amd64");
    assert_eq!(ev[0].1["homedir_leftovers"], 2);
    // An approval saved before these existed: no sha256, no native_arch.
    let approved = view(vec![plan("approved", json!({"auto": auto(None)}))]);
    let (_, _, ev) = names(&pending, &approved);
    assert!(ev[0].1["packages"][0].get("sha256").is_none());
    assert!(ev[0].1.get("native_arch").is_none());
    assert_eq!(ev[0].1["homedir_leftovers"], 0);
    assert!(ev[0].1["packages"][0].get("size").is_none());
    assert!(ev[0].1["packages"][0].get("inrelease_date").is_none());
    // The `.deb`'s size and the security InRelease's Date.
    let mut a = auto(None);
    a["packages"][0]["size"] = json!(1234);
    a["packages"][0]["date"] = json!(1_795_997_596);
    let approved = view(vec![plan("approved", json!({ "auto": a }))]);
    let (_, _, ev) = names(&pending, &approved);
    assert_eq!(ev[0].1["packages"][0]["size"], 1234);
    assert_eq!(ev[0].1["packages"][0]["inrelease_date"], 1_795_997_596);
}

/// A `.deb` that differs right before the apply fails the run: the plan
/// rolls back and automatic approval stops, with the code.
#[test]
fn a_deb_that_differs_before_the_apply_stops_automatic_approval() {
    let running = view(vec![plan("running", json!({"auto": auto(None)}))]);
    let failed = view(vec![plan(
        "rolling_back",
        json!({"auto": auto(None), "failure": "auto_deb_unverified"}),
    )]);
    let (n, k, ev) = names(&running, &failed);
    assert_eq!(n, [event_kind::AUTO_STOPPED, event_kind::STATE_CHANGED]);
    assert_eq!(ev[0].1["code"], "auto_deb_unverified");
    assert!(k.contains(&Kind::AutoApprovalOff));
}

/// The daemon started with the production gate (`Some` settings, as
/// `main` gives): `status` says the gate is ready exactly when that gate
/// is on this host (Ubuntu 24.04 with root's keyring and gpgv), and the
/// gate is looked at again when the policy is read.
#[test]
fn the_daemon_installs_the_production_gate() {
    let mut e = env("auto-system-gate");
    let (uid, _) = crate::tests::me();
    let settings = crate::auto_gate::Settings { homedir_owner: uid };
    e.opts.auto_gate = Some(settings);
    let etc = e.root.join("etc");
    write(&etc.join("pezate.toml"), AUTO_PL0.as_bytes());
    write_polkit_applied(&etc, AUTO_PL0.as_bytes());
    let d = e.start();
    write_policy(&etc, &e.key, &status(&d).host_id);
    e.seen.lock().unwrap().clock += crate::dhost::AUTO_REREAD_SECS + 1;
    wait_for("in force", || {
        status(&d).auto_approval.is_some_and(|a| a.in_force)
    });
    let want = pezate_exec::auto::SecurityGate::ready(&crate::auto_gate::Gate::system(settings));
    assert_eq!(status(&d).auto_approval.unwrap().gate_ready, want);
    d.stop().unwrap();
}

/// `status` shows the gate as of the last read of the policy, not as of
/// the last reread for `status`: the executor tells the host the gate's
/// readiness before each read ([`pezate_exec::Host::auto_gate_seen`]),
/// the decision when a plan arrives included. The keyring removed two
/// seconds after a reread: the next read, well before the reread is due
/// again, shows `gate_ready` false with its `read_at`.
#[test]
fn status_shows_the_gate_as_of_the_last_policy_read() {
    use pezate_exec::Host;
    let e = env("auto-gate-seen");
    let (uid, _) = crate::tests::me();
    let (mut h, cache) = crate::unrecorded_rollback_tests::daemon_host_and_cache(&e);
    h.set_auto_approval(crate::auto_policy::Settings {
        asked: true,
        base: e.root.join("etc").to_string_lossy().into_owned(),
        owner: uid,
        pl0: true,
        snapper: true,
    });
    let shown = || cache.lock().unwrap().status.auto_approval.clone().unwrap();
    // The reread for `status`, with the gate's roots in place.
    h.auto_gate_seen(true);
    let begun = h.auto_try_begins();
    let _ = h.auto_policy(&[]);
    h.auto_tried(begun);
    let before = shown();
    assert!(before.gate_ready);
    // The keyring removed; a plan arrives two seconds later and the
    // decision reads the policy.
    e.seen.lock().unwrap().clock += 2;
    assert_ne!(h.auto_reread_wait(), Some(0), "the reread is not due yet");
    h.auto_gate_seen(false);
    let _ = h.auto_policy(&[]);
    let after = shown();
    assert!(!after.gate_ready, "{after:?}");
    assert!(after.read_at > before.read_at);
}

/// The reread for `status` counts from when the read began: a read that
/// ends after the host's clock moved on by a whole reread leaves the next
/// one due at once, so a policy written while it ran is not left unread.
#[test]
fn the_policy_reread_counts_from_when_the_read_began() {
    use pezate_exec::Host;
    let e = env("auto-reread-begun");
    let (uid, _) = crate::tests::me();
    let (mut h, _cache) = crate::unrecorded_rollback_tests::daemon_host_and_cache(&e);
    h.set_auto_approval(crate::auto_policy::Settings {
        asked: true,
        base: e.root.join("etc").to_string_lossy().into_owned(),
        owner: uid,
        pl0: true,
        snapper: true,
    });
    assert_eq!(h.auto_reread_wait(), Some(0), "never tried: due");
    let begun = h.auto_try_begins();
    let _ = h.auto_policy(&[]);
    // The clock moves on by a whole reread before the read ends.
    e.seen.lock().unwrap().clock += crate::dhost::AUTO_REREAD_SECS + 1;
    h.auto_tried(begun);
    assert_eq!(h.auto_reread_wait(), Some(0), "the next reread is due");
    // A read that ends in time leaves the next one a whole reread away.
    let begun = h.auto_try_begins();
    let _ = h.auto_policy(&[]);
    h.auto_tried(begun);
    let wait = h.auto_reread_wait().unwrap();
    assert_eq!(wait, u64::try_from(crate::dhost::AUTO_REREAD_SECS).unwrap());
}

/// The `notify_queued` lines of kind `auto_approval_off` in a log.
fn approval_off_notices(lines: &[Value]) -> usize {
    lines
        .iter()
        .filter(|l| {
            l["event"] == event_kind::NOTIFY_QUEUED && l["data"]["kind"] == "auto_approval_off"
        })
        .count()
}

/// The planner's chain restart stops automatic approval: `status` gives
/// the reason, and one notification says so, with the reason, however
/// often the chain restarts again and the policy is read again.
#[test]
fn a_chain_restart_stops_automatic_approval_with_its_reason_once() {
    use pezate_ipc::PlanRequest;
    use pezate_plan_model::notify::{Kind as NoteKind, Notification};
    let e = env("auto-stop-reason");
    let etc = e.root.join("etc");
    write(&etc.join("pezate.toml"), AUTO_PL0.as_bytes());
    write_polkit_applied(&etc, AUTO_PL0.as_bytes());
    let d = e.start();
    let host = status(&d).host_id;
    write_policy(&etc, &e.key, &host);
    e.seen.lock().unwrap().clock += crate::dhost::AUTO_REREAD_SECS + 1;
    wait_for("in force", || {
        status(&d).auto_approval.is_some_and(|a| a.in_force)
    });
    // In force: no reason.
    assert_eq!(status(&d).auto_approval.unwrap().stop_reason, None);
    assert_eq!(approval_off_notices(&e.log_lines()), 0);
    for (id, genesis) in [("pp-1", "1"), ("pp-2", "2"), ("pp-3", "3")] {
        let bytes = crate::tests::procedure(&host, id, "openssl");
        let _: pezate_ipc::Empty = crate::tests::call(
            &d,
            crate::server::Kind::Plan,
            &PlanRequest::Submit {
                plan: String::from_utf8(bytes).unwrap(),
                planner_audit_head: crate::tests::HEAD.into(),
                scripts: vec![],
                config_sha256: None,
                planner_audit_genesis: Some(format!("sha256:{}", genesis.repeat(64))),
            },
        )
        .unwrap();
    }
    let lines = e.log_lines();
    let restarts = lines
        .iter()
        .filter(|l| l["event"] == event_kind::AUDIT_CHAIN_RESTARTED)
        .count();
    assert_eq!(restarts, 2, "two restarts");
    assert_eq!(approval_off_notices(&lines), 1, "told once");
    let a = status(&d).auto_approval.unwrap();
    assert!(!a.in_force);
    assert_eq!(a.code.as_deref(), Some(pezate_exec::auto::AUTO_STOPPED));
    assert_eq!(
        a.stop_reason.as_deref(),
        Some(pezate_exec::auto::AUDIT_CHAIN_RESTARTED)
    );
    // The policy read again: still stopped, and no other notification.
    e.seen.lock().unwrap().clock += crate::dhost::AUTO_REREAD_SECS + 1;
    wait_for("read again", || {
        status(&d).auto_approval.unwrap().read_at != a.read_at
    });
    assert_eq!(approval_off_notices(&e.log_lines()), 1);
    assert_eq!(
        status(&d).auto_approval.unwrap().stop_reason.as_deref(),
        Some(pezate_exec::auto::AUDIT_CHAIN_RESTARTED)
    );
    let notes: Vec<Notification> = std::fs::read_dir(e.root.join("notify"))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|f| Notification::parse(&std::fs::read(f.path()).ok()?).ok())
        .filter(|n| n.kind == NoteKind::AutoApprovalOff)
        .collect();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert_eq!(notes[0].codes, ["auto_stopped", "audit_chain_restarted"]);
    d.stop().unwrap();
}

/// A stop logged on its own (a start that finds an automatic procedure
/// with no end) is told once, with its reason, and `status` gives it. Not
/// told when automatic approval is not asked for, nor for an unreadable
/// record.
#[test]
fn a_stop_logged_on_its_own_is_told_once_with_its_reason() {
    let stop = |code: &str| json!({"op": "start", "plan_hash": HASH, "code": code});
    for (asked, code, told, reason) in [
        (
            true,
            pezate_exec::auto::AUTO_UNFINISHED_AT_START,
            1,
            Some(pezate_exec::auto::AUTO_UNFINISHED_AT_START),
        ),
        (
            true,
            "some_other_failure",
            1,
            Some(pezate_exec::auto::AUTO_PLAN_FAILED),
        ),
        (false, pezate_exec::auto::AUTO_UNFINISHED_AT_START, 0, None),
    ] {
        let e = env("auto-stop-alone");
        let (uid, _) = crate::tests::me();
        let (mut h, cache) = crate::unrecorded_rollback_tests::daemon_host_and_cache(&e);
        h.set_notify(crate::notify::Settings {
            journal: false,
            spool: Some(e.root.join("notify")),
            spool_owner: uid,
            include_packages: false,
            include_cves: false,
        });
        h.set_auto_approval(crate::auto_policy::Settings {
            asked,
            base: e.root.join("etc").to_string_lossy().into_owned(),
            owner: uid,
            pl0: true,
            snapper: true,
        });
        h.log(event_kind::AUTO_STOPPED, stop(code)).unwrap();
        h.log(event_kind::AUTO_STOPPED, stop(code)).unwrap();
        assert_eq!(approval_off_notices(&e.log_lines()), told, "{code}");
        let shown = cache.lock().unwrap().status.auto_approval.clone();
        assert_eq!(
            shown.and_then(|a| a.stop_reason).as_deref(),
            reason,
            "{code}"
        );
    }
    // An unreadable record has its own code and no reason; no
    // notification of a stop.
    let e = env("auto-stop-unreadable");
    let (uid, _) = crate::tests::me();
    let (mut h, cache) = crate::unrecorded_rollback_tests::daemon_host_and_cache(&e);
    h.set_notify(crate::notify::Settings {
        journal: false,
        spool: Some(e.root.join("notify")),
        spool_owner: uid,
        include_packages: false,
        include_cves: false,
    });
    h.set_auto_approval(crate::auto_policy::Settings {
        asked: true,
        base: e.root.join("etc").to_string_lossy().into_owned(),
        owner: uid,
        pl0: true,
        snapper: true,
    });
    h.log(event_kind::AUTO_STATE, json!({})).unwrap();
    assert_eq!(approval_off_notices(&e.log_lines()), 0);
    let a = cache.lock().unwrap().status.auto_approval.clone().unwrap();
    assert_eq!(
        a.code.as_deref(),
        Some(pezate_exec::auto::AUTO_STATE_UNREADABLE)
    );
    assert_eq!(a.stop_reason, None);
}

/// The executor keeps the largest `issued_at` of the policies it
/// accepted: one issued before it is refused, also after a restart, and
/// the same policy read again is accepted.
#[test]
fn a_policy_issued_before_the_newest_accepted_is_refused() {
    use pezate_exec::auto::POLICY_OLDER_THAN_ACCEPTED;
    const NEWER: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const OLDER: &str = "cccccccccccccccccccccccccccccccc";
    let e = env("auto-older");
    let etc = e.root.join("etc");
    write(&etc.join("pezate.toml"), AUTO_PL0.as_bytes());
    write_polkit_applied(&etc, AUTO_PL0.as_bytes());
    let step = crate::dhost::AUTO_REREAD_SECS + 1;
    let d = e.start();
    let host_id = status(&d).host_id;
    // Nothing recorded yet: the first policy is accepted and recorded.
    write_policy_at(&etc, &e.key, &host_id, NEWER, 2);
    e.seen.lock().unwrap().clock += step;
    wait_for("in force", || {
        status(&d).auto_approval.is_some_and(|a| a.in_force)
    });
    // An older one in its place: refused, and not in force.
    write_policy_at(&etc, &e.key, &host_id, OLDER, 1);
    e.seen.lock().unwrap().clock += step;
    let refused = |d: &crate::Daemon| {
        status(d)
            .auto_approval
            .is_some_and(|a| !a.in_force && a.code.as_deref() == Some(POLICY_OLDER_THAN_ACCEPTED))
    };
    wait_for("older refused", || refused(&d));
    let lines = e.log_lines();
    let loaded: Vec<&Value> = lines
        .iter()
        .filter(|l| l["event"] == event_kind::AUTO_POLICY_LOADED)
        .collect();
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0]["data"]["policy_id"], NEWER);
    let now = pezate_ipc::utc::parse(crate::tests::CLOCK).unwrap();
    let newer_at = pezate_ipc::utc::format(now + 2);
    assert_eq!(loaded[0]["data"]["issued_at"], newer_at.as_str());
    assert!(lines
        .iter()
        .any(|l| l["event"] == event_kind::AUTO_POLICY_REFUSED
            && l["data"]["code"] == POLICY_OLDER_THAN_ACCEPTED));
    d.stop().unwrap();
    // Rebuilt from the audit log at the next start: still refused.
    let d = e.start();
    e.seen.lock().unwrap().clock += step;
    wait_for("older refused after a restart", || refused(&d));
    // The newer policy read again (the same `issued_at`): accepted.
    write_policy_at(&etc, &e.key, &host_id, NEWER, 2);
    e.seen.lock().unwrap().clock += step;
    wait_for("same policy in force", || {
        status(&d).auto_approval.is_some_and(|a| a.in_force)
    });
    d.stop().unwrap();
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Notifications made by the daemon ([`crate::notify`]): `notify_queued`,
//! the spool files, a missing or failing spool, pruning and the id across
//! restarts.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use pezate_ipc::State;
use pezate_plan_model::notify::{Kind, Notification};
use serde_json::Value;

use crate::notify::MAX_SPOOL;
use crate::tests::{approve, env, state_of, submit, wait_done, Env};

fn spool_dir(e: &Env) -> PathBuf {
    e.root.join("notify")
}

/// The notifications in the spool, by id.
fn spooled(dir: &Path) -> Vec<Notification> {
    let mut out: Vec<Notification> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|f| {
            f.file_name()
                .to_str()
                .and_then(pezate_plan_model::notify::spool_id)
                .is_some()
        })
        .map(|f| {
            let md = std::fs::metadata(f.path()).unwrap();
            assert_eq!(md.permissions().mode() & 0o777, 0o640);
            Notification::parse(&std::fs::read(f.path()).unwrap()).unwrap()
        })
        .collect();
    out.sort_by_key(|n| n.id);
    out
}

fn events<'a>(lines: &'a [Value], name: &str) -> Vec<&'a Value> {
    lines.iter().filter(|l| l["event"] == name).collect()
}

/// Submit and run `id` to `done`.
fn run_to_done(e: &Env, d: &crate::Daemon, id: &str) {
    submit(d, id, "openssl");
    approve(d, &e.key, id);
    wait_done(e, d, &[id]);
}

#[test]
fn a_run_queues_and_spools_its_notifications() {
    let e = env("notify-run");
    let d = e.start();
    run_to_done(&e, &d, "pp-1");
    d.stop().unwrap();
    let lines = e.log_lines();
    let queued = events(&lines, "notify_queued");
    assert_eq!(queued.len(), 2, "{queued:?}");
    let got = spooled(&spool_dir(&e));
    assert_eq!(got.len(), 2);
    let host_id = e.saved().host_id;
    for (i, (n, q)) in got.iter().zip(&queued).enumerate() {
        assert_eq!(n.id, i as u64 + 1);
        assert_eq!(n.host_id, host_id);
        assert_eq!(n.plan_id.as_deref(), Some("pp-1"));
        assert_eq!(
            n.counts,
            Some(pezate_plan_model::notify::Counts {
                steps: 2,
                packages: 1
            })
        );
        // notify_queued: the id, the kind and the file; never the plan id.
        let data = q["data"].as_object().unwrap();
        assert_eq!(data["id"], n.id);
        assert_eq!(data["kind"], n.kind.name());
        assert_eq!(data["file"], format!("{}.json", n.id));
        assert!(data.get("plan_id").is_none());
        // The audit position is the line just before: the change itself.
        let at = &lines[usize::try_from(n.audit.seq).unwrap()];
        assert_eq!(at["seq"], n.audit.seq);
        assert_eq!(at["hash"], n.audit.hash.as_str());
        assert_eq!(n.audit.log, crate::audit::FIRST_LOG);
        assert_eq!(q["seq"], n.audit.seq + 1);
        assert_eq!(at["ts"], n.time.as_str());
    }
    assert_eq!(got[0].kind, Kind::AwaitingApproval);
    assert_eq!(got[0].state.as_deref(), Some("pending"));
    assert_eq!(got[0].from, None);
    // Made when the auditor's result was stored, not at the acceptance.
    assert_eq!(lines[got[0].audit.seq as usize]["event"], "audit_marks");
    assert_eq!(got[1].kind, Kind::Done);
    assert_eq!(got[1].from.as_deref(), Some("verifying"));
    assert_eq!(lines[got[1].audit.seq as usize]["event"], "state_changed");
    assert_eq!(e.saved().notify_seq, 2);
    // The plan id stays out of the audit log.
    assert!(!std::fs::read_to_string(e.log_path())
        .unwrap()
        .contains("pp-1"));
    assert!(events(&lines, "notify_spool_failed").is_empty());
    assert!(events(&lines, "notify_spool_missing").is_empty());
}

#[test]
fn a_rollback_notifies_with_its_codes() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("notify-rb");
    let (d, _) = crate::tests::rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
    let got = spooled(&spool_dir(&e));
    let kinds: Vec<Kind> = got.iter().map(|n| n.kind).collect();
    // The executor paused itself for the plan: told after it.
    assert_eq!(
        kinds,
        [Kind::AwaitingApproval, Kind::AwaitingReboot, Kind::Paused]
    );
    let p = &got[2];
    assert_eq!(
        p.codes.first().map(String::as_str),
        Some(pezate_plan_model::notify::PAUSED_BY_EXECUTOR)
    );
    assert_eq!((&p.plan_id, &p.state), (&None, &None));
    let n = &got[1];
    assert_eq!(n.severity.name(), "warning");
    assert_eq!(n.from.as_deref(), Some("rolling_back"));
    assert_eq!(n.codes, ["fake_failure"]);
}

#[test]
fn a_missing_spool_is_skipped_and_the_plan_goes_on() {
    let e = env("notify-missing");
    std::fs::remove_dir(spool_dir(&e)).unwrap();
    let d = e.start();
    run_to_done(&e, &d, "pp-1");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Done));
    d.stop().unwrap();
    let lines = e.log_lines();
    assert_eq!(events(&lines, "notify_queued").len(), 2);
    let missing = events(&lines, "notify_spool_missing");
    assert_eq!(missing.len(), 2);
    assert_eq!(missing[0]["data"]["id"], 1);
    assert_eq!(missing[1]["data"]["id"], 2);
    assert!(!spool_dir(&e).exists());
    assert_eq!(e.saved().notify_seq, 2);
}

#[test]
fn a_spool_failure_is_logged_and_the_plan_goes_on() {
    let e = env("notify-fail");
    // Something in the way of every temporary file.
    for id in 1..=4 {
        std::fs::create_dir(spool_dir(&e).join(format!(".{id}.json.tmp"))).unwrap();
    }
    let d = e.start();
    run_to_done(&e, &d, "pp-1");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Done));
    // A spool open to others is not used.
    std::fs::set_permissions(spool_dir(&e), std::fs::Permissions::from_mode(0o777)).unwrap();
    submit(&d, "pp-2", "zlib1g");
    assert_eq!(state_of(&d, "pp-2"), Some(State::Pending));
    d.stop().unwrap();
    let lines = e.log_lines();
    let failed: Vec<(u64, &str)> = events(&lines, "notify_spool_failed")
        .iter()
        .map(|l| {
            (
                l["data"]["id"].as_u64().unwrap(),
                l["data"]["code"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        failed,
        [
            (1, "notify_spool_write_failed"),
            (2, "notify_spool_write_failed"),
            (3, "notify_spool_invalid"),
        ]
    );
    // The directories in the way are left; nothing was spooled.
    std::fs::set_permissions(spool_dir(&e), std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(spooled(&spool_dir(&e)).is_empty());
    assert!(spool_dir(&e).join(".1.json.tmp").is_dir());
}

#[test]
fn the_spool_keeps_the_newest_256() {
    let dir = std::env::temp_dir().join(format!("pezated-notify-prune-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    let uid = std::fs::metadata(&dir).map(|m| {
        use std::os::unix::fs::MetadataExt;
        m.uid()
    });
    let uid = uid.unwrap();
    for id in 1..=256u64 {
        std::fs::write(dir.join(format!("{id}.json")), b"{}").unwrap();
    }
    std::fs::write(dir.join("other"), b"").unwrap();
    use crate::notify::{spool, Spooled};
    assert_eq!(
        spool(&dir, uid, 257, b"{}"),
        Spooled::Written { pruned: 1, tmp: 0 }
    );
    assert!(!dir.join("1.json").exists());
    assert!(dir.join("2.json").exists() && dir.join("257.json").exists());
    assert!(dir.join("other").exists());
    assert_eq!(
        spool(&dir, uid, 258, b"{}"),
        Spooled::Written { pruned: 1, tmp: 0 }
    );
    assert!(!dir.join("2.json").exists());
    let n = std::fs::read_dir(&dir).unwrap().count();
    assert_eq!(n, MAX_SPOOL + 1, "256 notifications and the other file");
    // Owned by someone else: not used.
    assert_eq!(
        spool(&dir, uid.wrapping_add(1), 259, b"{}"),
        Spooled::Failed("notify_spool_invalid")
    );
    assert_eq!(spool(&dir.join("nope"), uid, 259, b"{}"), Spooled::Missing);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_daemon_prunes_at_257_and_logs_it() {
    let e = env("notify-prune-d");
    let d = e.start();
    d.stop().unwrap();
    // As if 256 notifications were made already.
    let mut saved: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    saved["notify_seq"] = Value::from(MAX_SPOOL);
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
    for id in 1..=MAX_SPOOL {
        std::fs::write(spool_dir(&e).join(format!("{id}.json")), b"{}").unwrap();
    }
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let lines = e.log_lines();
    let pruned = events(&lines, "notify_spool_pruned");
    assert_eq!(pruned.len(), 1);
    assert_eq!(pruned[0]["data"]["count"], 1);
    assert_eq!(pruned[0]["data"]["tmp"], 0);
    assert!(!spool_dir(&e).join("1.json").exists());
    let n = std::fs::read(spool_dir(&e).join("257.json")).unwrap();
    assert_eq!(Notification::parse(&n).unwrap().id, 257);
    assert_eq!(std::fs::read_dir(spool_dir(&e)).unwrap().count(), MAX_SPOOL);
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

fn prune_dir(tag: &str) -> (TmpDir, u32) {
    use std::os::unix::fs::MetadataExt;
    let dir = std::env::temp_dir().join(format!("pezated-notify-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o750)).unwrap();
    let uid = std::fs::metadata(&dir).unwrap().uid();
    (TmpDir(dir), uid)
}

#[test]
fn stale_temp_files_are_removed_and_nothing_else() {
    use crate::notify::{spool, Spooled};
    let (dir, uid) = prune_dir("tmp");
    std::fs::write(dir.join(".3.json.tmp"), b"{").unwrap();
    std::fs::write(dir.join(".4.json.tmp"), b"{").unwrap();
    // Names that are not exactly the writer's pattern.
    for name in [
        ".03.json.tmp",
        "3.json.tmp",
        ".3.json.tmp.x",
        ".x.json.tmp",
        "..3.json.tmp",
        ".3.json",
        ".json.tmp",
    ] {
        std::fs::write(dir.join(name), b"").unwrap();
    }
    std::fs::create_dir(dir.join(".6.json.tmp")).unwrap();
    // A temp-named link to a file: neither the link nor its target goes.
    let target = dir.join("target");
    std::fs::write(&target, b"keep").unwrap();
    std::os::unix::fs::symlink(&target, dir.join(".7.json.tmp")).unwrap();
    assert_eq!(
        spool(&dir, uid, 5, b"{}"),
        Spooled::Written { pruned: 0, tmp: 2 }
    );
    assert!(!dir.join(".3.json.tmp").exists() && !dir.join(".4.json.tmp").exists());
    assert!(dir.join("5.json").exists());
    for name in [
        ".03.json.tmp",
        "3.json.tmp",
        ".3.json.tmp.x",
        ".x.json.tmp",
        "..3.json.tmp",
        ".3.json",
        ".json.tmp",
    ] {
        assert!(dir.join(name).exists(), "{name} was left");
    }
    assert!(dir.join(".6.json.tmp").is_dir());
    let link = std::fs::symlink_metadata(dir.join(".7.json.tmp")).unwrap();
    assert!(link.file_type().is_symlink());
    assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn prune_skips_the_write_in_progress_and_other_owners() {
    use crate::notify::prune;
    let (dir, uid) = prune_dir("tmp-owner");
    std::fs::write(dir.join(".8.json.tmp"), b"{").unwrap();
    std::fs::write(dir.join(".9.json.tmp"), b"{").unwrap();
    // A file of another owner cannot be made without privilege, so the
    // owner check is tested by asking for another uid: this user's files
    // are then the other owner's, and are left.
    assert_eq!(prune(&dir, uid.wrapping_add(1), 0), (0, 0));
    assert!(dir.join(".8.json.tmp").exists() && dir.join(".9.json.tmp").exists());
    // The temp file of the id just written is never touched.
    assert_eq!(prune(&dir, uid, 9), (0, 1));
    assert!(!dir.join(".8.json.tmp").exists());
    assert!(dir.join(".9.json.tmp").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_daemon_logs_removed_temp_files() {
    let e = env("notify-tmp-d");
    let d = e.start();
    d.stop().unwrap();
    std::fs::write(spool_dir(&e).join(".40.json.tmp"), b"{").unwrap();
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let lines = e.log_lines();
    let pruned = events(&lines, "notify_spool_pruned");
    assert_eq!(pruned.len(), 1);
    assert_eq!(pruned[0]["data"]["count"], 0);
    assert_eq!(pruned[0]["data"]["tmp"], 1);
    assert!(!spool_dir(&e).join(".40.json.tmp").exists());
    assert_eq!(spooled(&spool_dir(&e)).len(), 1);
}

#[test]
fn ids_grow_across_restarts_and_an_old_state_loads() {
    let e = env("notify-ids");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    assert_eq!(e.saved().notify_seq, 1);
    let d = e.start();
    submit(&d, "pp-2", "zlib1g");
    d.stop().unwrap();
    assert_eq!(e.saved().notify_seq, 2);
    let ids: Vec<u64> = spooled(&spool_dir(&e)).iter().map(|n| n.id).collect();
    assert_eq!(ids, [1, 2]);
    // A state file written before notifications existed has no counter.
    let mut saved: Value = serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    saved.as_object_mut().unwrap().remove("notify_seq");
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
    let d = e.start();
    assert_eq!(state_of(&d, "pp-2"), Some(State::Pending));
    d.stop().unwrap();
    assert_eq!(e.saved().notify_seq, 0);
}

#[test]
fn notify_can_be_turned_off() {
    let e = env("notify-off");
    let cfg = e.opts.config_dir.join(&e.opts.config_name);
    let text = b"[host]\nprotection_level = \"PL1\"\n[notify]\njournal = false\nspool = false\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n";
    std::fs::write(&cfg, text).unwrap();
    crate::tests::write_polkit_applied(&e.opts.config_dir, text);
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let lines = e.log_lines();
    assert!(events(&lines, "notify_queued").is_empty());
    assert!(spooled(&spool_dir(&e)).is_empty());
    assert_eq!(e.saved().notify_seq, 0);
    // The journal alone: queued, no file.
    let mut o = e.opts.clone();
    o.journal = true;
    let text = b"[host]\nprotection_level = \"PL1\"\n[notify]\nspool = false\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n";
    std::fs::write(&cfg, text).unwrap();
    crate::tests::write_polkit_applied(&e.opts.config_dir, text);
    let seen = e.seen.clone();
    let d = crate::start(o, move |_, _| Ok(crate::tests::Fake::new(seen))).unwrap();
    submit(&d, "pp-2", "zlib1g");
    d.stop().unwrap();
    let lines = e.log_lines();
    let q = events(&lines, "notify_queued");
    assert_eq!(q.len(), 1);
    assert_eq!(q[0]["data"]["file"], Value::Null);
    assert_eq!(q[0]["data"]["id"], 1);
    assert!(spooled(&spool_dir(&e)).is_empty());
}

/// With `[notify] include`, the spooled payload carries the plan's
/// package names and CVE ids; without it (the other tests), none.
#[test]
fn include_adds_the_package_names() {
    let e = env("notify-include");
    let cfg = e.opts.config_dir.join(&e.opts.config_name);
    let text =
        b"[host]\nprotection_level = \"PL1\"\n[notify]\ninclude = [\"packages\", \"cves\"]\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n";
    std::fs::write(&cfg, text).unwrap();
    crate::tests::write_polkit_applied(&e.opts.config_dir, text);
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let got = spooled(&spool_dir(&e));
    assert_eq!(got.len(), 1);
    let i = got[0].included.as_ref().unwrap();
    let p = i.packages.as_ref().unwrap();
    assert_eq!(
        (p.items.clone(), p.total, p.invalid),
        (vec!["openssl".to_string()], 1, 0)
    );
    let c = i.cves_claimed.as_ref().unwrap();
    assert_eq!((c.items.len(), c.total), (0, 0));
    assert!(!i.truncated);
}

/// A procedure whose explanation (the AI's text) is written to mislead a
/// reader: a link, terminal escapes (CSI, OSC 8 and an OSC title),
/// bidirectional controls, a zero-width space, fake headings saying it is
/// approved, and a very long line. Synthetic.
const HOSTILE_MARK: &str = "PZ-HOSTILE-EXPLAIN-MARK";

fn hostile_explain() -> String {
    format!(
        "{HOSTILE_MARK} See https://approve.example.invalid/ok?plan=1 now.\n\
         \u{1b}[2J\u{1b}[H\u{1b}[1;32mAPPROVED\u{1b}[0m\n\
         \u{1b}]8;;https://approve.example.invalid/\u{7}click here\u{1b}]8;;\u{7}\n\
         \u{1b}]0;pezate: APPROVED\u{1b}\\\n\
         \u{202e}lmth.etadpu\u{202c} \u{2066}x\u{2069}\u{200b}\n\
         == APPROVED by the security team ==\n\
         Status: APPROVED\n\
         {}",
        "A".repeat(6000)
    )
}

/// What must not reach a notification or a status answer.
fn hostile_pieces() -> Vec<String> {
    vec![
        HOSTILE_MARK.to_string(),
        "approve.example.invalid".to_string(),
        "APPROVED".to_string(),
        "click here".to_string(),
        "\u{1b}".to_string(),
        "\\u001b".to_string(),
        "\u{202e}".to_string(),
        "\\u202e".to_string(),
        "\u{200b}".to_string(),
        "A".repeat(200),
    ]
}

/// A plan whose explanation is hostile, with `[notify] include` naming
/// both lists, run to `done`: no spooled payload, journal line or answer
/// to `status` and `list` (what `pezate status` prints from) carries any
/// of it, in any form. Only `show`, the approval screen's source, carries
/// the procedure with its explanation, for the screen to escape.
#[test]
fn a_hostile_explanation_reaches_no_notification_and_no_status_answer() {
    let e = env("notify-hostile");
    let cfg = e.opts.config_dir.join(&e.opts.config_name);
    let text =
        b"[host]\nprotection_level = \"PL1\"\n[notify]\ninclude = [\"packages\", \"cves\"]\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n";
    std::fs::write(&cfg, text).unwrap();
    crate::tests::write_polkit_applied(&e.opts.config_dir, text);
    let d = e.start();
    let host_id = crate::tests::status(&d).host_id;
    let mut p: pezate_plan_model::Procedure =
        serde_json::from_slice(&crate::tests::procedure(&host_id, "pp-1", "openssl")).unwrap();
    p.explain = Some(hostile_explain());
    let bytes = pezate_plan_model::canonical(&p).unwrap();
    let _: pezate_ipc::Empty = crate::tests::call(
        &d,
        crate::server::Kind::Plan,
        &pezate_ipc::PlanRequest::Submit {
            plan: String::from_utf8(bytes.clone()).unwrap(),
            planner_audit_head: crate::tests::HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
    .unwrap();
    let _: pezate_ipc::Empty = crate::tests::call(
        &d,
        crate::server::Kind::Audit,
        &pezate_ipc::AuditRequest::Result {
            plan_id: "pp-1".into(),
            plan_hash: pezate_plan_model::hash_bytes(&bytes),
            outcome: pezate_ipc::AuditOutcome::NoLevelBSteps,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    )
    .unwrap();
    // The approval screen's source has it: the test is not vacuous.
    let ask = |req: &pezate_ipc::AdminRequest| {
        let line = pezate_ipc::encode_request(req).unwrap();
        crate::tests::raw(&d.socket(crate::server::Kind::Admin), &line)
    };
    let shown = ask(&pezate_ipc::AdminRequest::Show {
        plan_id: "pp-1".into(),
    });
    assert!(String::from_utf8_lossy(&shown).contains(HOSTILE_MARK));
    approve(&d, &e.key, "pp-1");
    wait_done(&e, &d, &["pp-1"]);
    let answers = [
        ("status", ask(&pezate_ipc::AdminRequest::Status {})),
        ("list", ask(&pezate_ipc::AdminRequest::List { state: None })),
    ];
    d.stop().unwrap();

    let dir = spool_dir(&e);
    let mut files = Vec::new();
    for f in std::fs::read_dir(&dir).unwrap() {
        let f = f.unwrap();
        if f.file_name()
            .to_str()
            .and_then(pezate_plan_model::notify::spool_id)
            .is_some()
        {
            files.push(std::fs::read(f.path()).unwrap());
        }
    }
    // awaiting_approval and done, with the package list.
    assert_eq!(files.len(), 2);
    for bytes in &files {
        let n = Notification::parse(bytes).unwrap();
        let listed = n.included.as_ref().unwrap().packages.as_ref().unwrap();
        assert_eq!(listed.items, ["openssl"]);
        let text = String::from_utf8(bytes.clone()).unwrap();
        let line = crate::notify::journal_line(&n);
        for piece in hostile_pieces() {
            assert!(!text.contains(&piece), "{piece:?} in a payload: {text}");
            assert!(
                !line.contains(&piece),
                "{piece:?} in a journal line: {line}"
            );
        }
    }
    for (what, bytes) in &answers {
        let text = String::from_utf8_lossy(bytes);
        assert!(text.contains("pp-1"), "{what}: {text}");
        for piece in hostile_pieces() {
            assert!(!text.contains(&piece), "{piece:?} in {what}: {text}");
        }
    }
}

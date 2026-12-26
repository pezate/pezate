// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The host id file: published at every start from the state file, with
//! its mode and exact content, the same id across restarts, a start that
//! fails when it cannot be written, and a plan built from the published id
//! accepted end to end; the machine-id hash that tells a copied disk.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::{MetadataExt, PermissionsExt};

use pezate_ipc::{PlanRequest, State};
use pezate_plan_model::host_id;

use crate::server::Kind;
use crate::tests::{approve, call, env, procedure, state_of, status, submit, Env, Fake, HEAD};

fn try_start(e: &Env) -> Result<crate::Daemon, crate::StartError> {
    let seen = e.seen.clone();
    crate::start(e.opts.clone(), move |_, _| Ok(Fake::new(seen)))
}

fn uid() -> u32 {
    std::fs::metadata("/proc/self").unwrap().uid()
}

#[test]
fn published_with_mode_and_content_and_kept_across_restarts() {
    let e = env("hostid");
    let path = e.opts.host_id_file.clone();
    assert!(!path.exists());
    let d = e.start();
    let id = e.saved().host_id;
    assert_eq!(status(&d).host_id, id);
    let m = std::fs::symlink_metadata(&path).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(m.mode() & 0o7777, 0o644);
    assert_eq!(m.uid(), uid());
    assert_eq!(std::fs::read(&path).unwrap(), format!("{id}\n").as_bytes());
    // The readers' own check accepts it.
    assert_eq!(host_id::read_file(&path, uid()).unwrap(), id);
    // No temporary file is left.
    assert!(!path.with_file_name(".host_id.tmp").exists());
    d.stop().unwrap();

    // Spoiled between starts, and a leftover temporary file: the next
    // start writes the state's id again, with its mode.
    std::fs::write(&path, b"0123456789abcdef0123456789abcdef\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
    std::fs::write(path.with_file_name(".host_id.tmp"), b"x").unwrap();
    let d = e.start();
    assert_eq!(e.saved().host_id, id);
    assert_eq!(host_id::read_file(&path, uid()).unwrap(), id);
    assert_eq!(
        std::fs::symlink_metadata(&path).unwrap().mode() & 0o7777,
        0o644
    );
    assert!(!path.with_file_name(".host_id.tmp").exists());
    d.stop().unwrap();

    // Removed: written again too.
    std::fs::remove_file(&path).unwrap();
    let d = e.start();
    assert_eq!(host_id::read_file(&path, uid()).unwrap(), id);
    d.stop().unwrap();
}

#[test]
fn a_start_that_cannot_publish_fails() {
    let mut e = env("hostid-fail");
    e.opts.host_id_file = e.run.join("missing").join("host_id");
    let err = try_start(&e).err().expect("must refuse");
    assert_eq!(err.code, "host_id_write_failed");
    assert_eq!(crate::codes::exit_code(err.code), 14);
    // Nothing was bound.
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        assert!(!e.run.join(k.dir()).join(k.file()).exists());
    }
    // A directory where the temporary file goes is not removed.
    let mut e = env("hostid-tmpdir");
    let tmp = e.run.join(".host_id.tmp");
    std::fs::create_dir(&tmp).unwrap();
    e.opts.host_id_file = e.run.join("host_id");
    assert_eq!(try_start(&e).err().unwrap().code, "host_id_write_failed");
    assert!(tmp.is_dir());
}

/// The planner's side: read the published file as the planner does, build
/// a plan with that id, and submit it to plan.sock; it is accepted, while
/// one with another id is refused.
#[test]
fn a_plan_with_the_published_id_is_accepted() {
    let e = env("hostid-e2e");
    let d = e.start();
    let id = host_id::read_file(&e.opts.host_id_file, uid()).unwrap();
    let submit = |plan_id: &str, host: &str| {
        let bytes = procedure(host, plan_id, "openssl");
        call::<_, pezate_ipc::Empty>(
            &d,
            Kind::Plan,
            &PlanRequest::Submit {
                plan: String::from_utf8(bytes).unwrap(),
                planner_audit_head: HEAD.into(),
                scripts: vec![],
                config_sha256: None,
                planner_audit_genesis: None,
            },
        )
    };
    submit("pp-1", &id).unwrap();
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    let first = if id.starts_with('0') { "1" } else { "0" };
    let other = format!("{first}{}", id.get(1..).unwrap());
    let err = submit("pp-2", &other).unwrap_err();
    assert!(format!("{err:?}").contains("wrong_host"), "{err:?}");
    assert_eq!(state_of(&d, "pp-2"), None);
    d.stop().unwrap();
}

// A copied disk: the machine-id's hash recorded at the first start and
// compared at each start after.

const MID_A: &str = "0123456789abcdef0123456789abcdef";
const MID_B: &str = "fedcba9876543210fedcba9876543210";

fn sha256_hex(s: &str) -> String {
    pezate_plan_model::hash_bytes(s.as_bytes())
        .strip_prefix("sha256:")
        .unwrap()
        .to_string()
}

fn set_machine_id(e: &Env, content: &str) {
    std::fs::write(&e.opts.machine_id_file, content).unwrap();
}

fn cloned_events(e: &Env) -> Vec<serde_json::Value> {
    e.log_lines()
        .into_iter()
        .filter(|l| l["event"] == crate::event_kind::HOST_ID_CLONED)
        .collect()
}

fn warns(d: &crate::Daemon) -> bool {
    status(d)
        .warnings
        .iter()
        .any(|w| w == pezate_ipc::warning::HOST_ID_CLONED)
}

fn shown(d: &crate::Daemon, id: &str) -> pezate_exec::Shown {
    call(
        d,
        Kind::Admin,
        &pezate_ipc::AdminRequest::Show { plan_id: id.into() },
    )
    .unwrap()
}

#[test]
fn the_first_start_records_the_machine_id_hash() {
    let e = env("mid-first");
    // Surrounding whitespace is trimmed, as /etc/machine-id ends in a
    // newline.
    set_machine_id(&e, &format!("{MID_A}\n"));
    let d = e.start();
    let saved = e.saved();
    assert_eq!(saved.machine_id_sha256, Some(sha256_hex(MID_A)));
    // Only the hash is kept, never the machine-id itself.
    let state = std::fs::read_to_string(e.state_path()).unwrap();
    assert!(!state.contains(MID_A));
    assert!(!warns(&d));
    d.stop().unwrap();

    // The same machine-id: no warning, no event, the same record.
    let d = e.start();
    assert!(!warns(&d));
    assert_eq!(e.saved().machine_id_sha256, Some(sha256_hex(MID_A)));
    submit(&d, "pp-1", "openssl");
    assert!(shown(&d, "pp-1").warnings.is_empty());
    d.stop().unwrap();
    assert!(cloned_events(&e).is_empty());
}

#[test]
fn another_machine_id_warns_once_and_refuses_nothing() {
    let e = env("mid-cloned");
    set_machine_id(&e, MID_A);
    let d = e.start();
    let id = e.saved().host_id;
    d.stop().unwrap();

    set_machine_id(&e, &format!("{MID_B}\n"));
    let d = e.start();
    // The audit event, once, with both hashes and never the machine-ids.
    let ev = cloned_events(&e);
    assert_eq!(ev.len(), 1, "{ev:?}");
    let data = &ev[0]["data"];
    assert_eq!(data["recorded"], sha256_hex(MID_A));
    assert_eq!(data["current"], sha256_hex(MID_B));
    let line = serde_json::to_string(&ev[0]).unwrap();
    assert!(!line.contains(MID_A) && !line.contains(MID_B), "{line}");
    // The warning in status and in show.
    assert!(warns(&d));
    submit(&d, "pp-1", "openssl");
    let s = shown(&d, "pp-1");
    assert_eq!(s.warnings, vec!["host_id_cloned".to_string()]);
    // Requests do not log it again; the warning stays while it runs.
    assert!(warns(&d));
    assert_eq!(cloned_events(&e).len(), 1);
    // Nothing is refused, and the host id and the record stay.
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    assert_eq!(status(&d).host_id, id);
    d.stop().unwrap();
    let saved = e.saved();
    assert_eq!(saved.host_id, id);
    assert_eq!(saved.machine_id_sha256, Some(sha256_hex(MID_A)));
    assert_eq!(host_id::read_file(&e.opts.host_id_file, uid()).unwrap(), id);

    // The next start logs it once more (once per start).
    let d = e.start();
    assert!(warns(&d));
    d.stop().unwrap();
    assert_eq!(cloned_events(&e).len(), 2);
}

#[test]
fn an_unreadable_machine_id_records_and_warns_nothing() {
    // Missing at the first start: nothing recorded.
    let e = env("mid-missing");
    let d = e.start();
    assert_eq!(e.saved().machine_id_sha256, None);
    assert!(!warns(&d));
    d.stop().unwrap();

    // Recorded, then missing or malformed: no warning, the record stays.
    set_machine_id(&e, MID_A);
    let d = e.start();
    d.stop().unwrap();
    for bad in ["", "uninitialized\n", &MID_B.to_uppercase(), &MID_B[1..]] {
        set_machine_id(&e, bad);
        let d = e.start();
        assert!(!warns(&d), "{bad:?}");
        d.stop().unwrap();
        assert_eq!(e.saved().machine_id_sha256, Some(sha256_hex(MID_A)));
    }
    std::fs::remove_file(&e.opts.machine_id_file).unwrap();
    let d = e.start();
    assert!(!warns(&d));
    d.stop().unwrap();
    // A directory in its place.
    std::fs::create_dir(&e.opts.machine_id_file).unwrap();
    let d = e.start();
    assert!(!warns(&d));
    d.stop().unwrap();
    assert_eq!(e.saved().machine_id_sha256, Some(sha256_hex(MID_A)));
    assert!(cloned_events(&e).is_empty());
}

#[test]
fn an_old_state_is_filled_in_silently() {
    let e = env("mid-old");
    let d = e.start();
    d.stop().unwrap();
    // A state written before the field existed.
    let path = e.state_path();
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(v.get("machine_id_sha256").is_none());
    v.as_object_mut().unwrap().remove("machine_id_sha256");
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();

    set_machine_id(&e, MID_B);
    let d = e.start();
    assert!(!warns(&d));
    d.stop().unwrap();
    assert_eq!(e.saved().machine_id_sha256, Some(sha256_hex(MID_B)));
    assert!(cloned_events(&e).is_empty());

    // A malformed recorded value is refused like any bad state.
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    v["machine_id_sha256"] = serde_json::json!("not-a-hash");
    std::fs::write(&path, serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(try_start(&e).err().unwrap().code, "state_invalid");
}

// The root runner's host id file (`/var/lib/pezate-runner/host_id` in
// production; here a file of this process, its owner injected).

const RUNNER_ID: &str = "00112233445566778899aabbccddeeff";

/// `e` reading the runner's host id file `runner_host_id`, owned by this
/// process; the file is not written.
fn with_runner_file(mut e: Env) -> Env {
    e.opts.runner_host_id_file = Some(e.root.join("runner_host_id"));
    e.opts.runner_host_id_owner = uid();
    e
}

fn put_runner_id(e: &Env, id: &str) {
    let p = e.opts.runner_host_id_file.clone().unwrap();
    std::fs::write(&p, format!("{id}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

fn runner_warns(d: &crate::Daemon) -> bool {
    has_warning(d, pezate_ipc::warning::RUNNER_HOST_ID_MISSING)
}

fn untrusted_warns(d: &crate::Daemon) -> bool {
    has_warning(d, pezate_ipc::warning::RUNNER_HOST_ID_UNTRUSTED)
}

fn has_warning(d: &crate::Daemon, code: &str) -> bool {
    status(d).warnings.iter().any(|w| w == code)
}

/// The `runner_host_id` field of each `daemon_start` event, in order.
fn start_fields(e: &Env) -> Vec<Option<String>> {
    start_field(e, "runner_host_id")
}

/// The `runner_host_id_reason` field of each `daemon_start` event.
fn start_reasons(e: &Env) -> Vec<Option<String>> {
    start_field(e, "runner_host_id_reason")
}

fn start_field(e: &Env, name: &str) -> Vec<Option<String>> {
    e.log_lines()
        .iter()
        .filter(|l| l["event"] == crate::event_kind::DAEMON_START)
        .map(|l| {
            l["data"]
                .get(name)
                .and_then(|v| v.as_str())
                .map(String::from)
        })
        .collect()
}

#[test]
fn the_first_start_adopts_the_runner_host_id_and_later_starts_match() {
    let e = with_runner_file(env("rhid-adopt"));
    put_runner_id(&e, RUNNER_ID);
    let d = e.start();
    assert_eq!(e.saved().host_id, RUNNER_ID);
    assert_eq!(status(&d).host_id, RUNNER_ID);
    assert_eq!(
        host_id::read_file(&e.opts.host_id_file, uid()).unwrap(),
        RUNNER_ID
    );
    assert!(!runner_warns(&d));
    d.stop().unwrap();
    // The same id at the next start: it starts, with no warning.
    let d = e.start();
    assert_eq!(e.saved().host_id, RUNNER_ID);
    assert!(!runner_warns(&d));
    d.stop().unwrap();
}

#[test]
fn another_runner_host_id_refuses_the_start() {
    let e = with_runner_file(env("rhid-mismatch"));
    put_runner_id(&e, RUNNER_ID);
    e.start().stop().unwrap();
    let before = std::fs::read(e.state_path()).unwrap();
    put_runner_id(&e, &"f".repeat(32));
    let err = try_start(&e).err().expect("must refuse");
    assert_eq!(err.code, crate::server::RUNNER_HOST_ID_MISMATCH);
    assert_eq!(err.code, "runner_host_id_mismatch");
    assert_eq!(err.exit_code(), 7);
    assert_eq!(err.hint, Some(crate::server::RUNNER_HOST_ID_MISMATCH_HINT));
    // Nothing was written or bound, and the id stays.
    assert_eq!(std::fs::read(e.state_path()).unwrap(), before);
    assert_eq!(e.saved().host_id, RUNNER_ID);
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        assert!(!e.run.join(k.dir()).join(k.file()).exists());
    }
}

#[test]
fn a_missing_runner_host_id_file_starts_with_a_warning() {
    let e = with_runner_file(env("rhid-missing"));
    put_runner_id(&e, RUNNER_ID);
    e.start().stop().unwrap();
    std::fs::remove_file(e.opts.runner_host_id_file.as_ref().unwrap()).unwrap();
    let d = e.start();
    assert!(runner_warns(&d));
    assert_eq!(status(&d).host_id, RUNNER_ID);
    // In the order of warning::ALL, with the executor's own warnings.
    let s = status(&d);
    let pos = |c: &str| pezate_ipc::warning::ALL.iter().position(|w| *w == c);
    let order: Vec<_> = s.warnings.iter().map(|w| pos(w)).collect();
    assert!(order.iter().all(Option::is_some), "{:?}", s.warnings);
    assert!(order.windows(2).all(|p| p[0] < p[1]), "{:?}", s.warnings);
    assert!(!untrusted_warns(&d));
    d.stop().unwrap();
    // Not of the form: there, so not missing (the package would not
    // write it again).
    let p = e.opts.runner_host_id_file.clone().unwrap();
    std::fs::write(&p, b"not a host id\n").unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
    let d = e.start();
    assert!(!runner_warns(&d));
    assert!(untrusted_warns(&d));
    d.stop().unwrap();
    // Back in place: no warning.
    put_runner_id(&e, RUNNER_ID);
    let d = e.start();
    assert!(!runner_warns(&d));
    assert!(!untrusted_warns(&d));
    d.stop().unwrap();
    // Each start names its warning in daemon_start, absent when good.
    let missing = Some(pezate_ipc::warning::RUNNER_HOST_ID_MISSING.to_string());
    let untrusted = Some(pezate_ipc::warning::RUNNER_HOST_ID_UNTRUSTED.to_string());
    assert_eq!(
        start_fields(&e),
        vec![None, missing.clone(), untrusted, None]
    );
    let reason = |c: &str| Some(c.to_string());
    assert_eq!(
        start_reasons(&e),
        vec![
            None,
            reason(pezate_exec_host::runner_host_id::MISSING),
            reason(pezate_exec_host::runner_host_id::INVALID),
            None
        ]
    );
}

/// A start of `e` reading the runner's host id from `path` instead.
fn start_at(e: &Env, path: &std::path::Path) -> crate::Daemon {
    let mut o = e.opts.clone();
    o.runner_host_id_file = Some(path.to_path_buf());
    let seen = e.seen.clone();
    crate::start(o, move |_, _| Ok(Fake::new(seen))).unwrap()
}

#[test]
fn only_an_absent_runner_host_id_path_is_missing() {
    use pezate_exec_host::runner_host_id as rh;
    let e = with_runner_file(env("rhid-kinds"));
    put_runner_id(&e, RUNNER_ID);
    e.start().stop().unwrap();
    let p = e.opts.runner_host_id_file.clone().unwrap();
    let mut want = vec![None];
    let mut check = |d: crate::Daemon, missing: bool, reason: &'static str| {
        assert_eq!(runner_warns(&d), missing, "{reason}");
        assert_eq!(untrusted_warns(&d), !missing, "{reason}");
        assert_eq!(status(&d).host_id, RUNNER_ID, "{reason}");
        d.stop().unwrap();
        want.push(Some(reason));
    };
    // An absent parent directory: missing.
    check(
        start_at(&e, &e.root.join("none/host_id")),
        true,
        rh::MISSING,
    );
    // A regular file as the parent.
    check(start_at(&e, &p.join("host_id")), false, rh::PARENT_NOT_DIR);
    // A socket at the path.
    std::fs::remove_file(&p).unwrap();
    let listener = std::os::unix::net::UnixListener::bind(&p).unwrap();
    check(e.start(), false, rh::NOT_FILE);
    drop(listener);
    std::fs::remove_file(&p).unwrap();
    // A file that may not be read, and a directory that may not be
    // searched (root reads and searches whatever the mode says).
    put_runner_id(&e, RUNNER_ID);
    if !std::fs::metadata(&p).is_ok_and(|m| m.uid() == 0) {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o200)).unwrap();
        check(e.start(), false, rh::DENIED);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let sub = e.root.join("rhid-sub");
        std::fs::create_dir(&sub).unwrap();
        std::fs::copy(&p, sub.join("host_id")).unwrap();
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o600)).unwrap();
        let d = start_at(&e, &sub.join("host_id"));
        std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
        check(d, false, rh::DENIED);
    }
    // Good again: no warning, and the id stays.
    let d = e.start();
    assert!(!runner_warns(&d));
    assert!(!untrusted_warns(&d));
    d.stop().unwrap();
    want.push(None);
    let want: Vec<_> = want.into_iter().map(|r| r.map(String::from)).collect();
    assert_eq!(start_reasons(&e), want);
    assert_eq!(e.saved().host_id, RUNNER_ID);
}

#[test]
fn an_untrusted_runner_host_id_file_starts_with_its_own_warning() {
    let e = with_runner_file(env("rhid-untrusted"));
    put_runner_id(&e, RUNNER_ID);
    e.start().stop().unwrap();
    let p = e.opts.runner_host_id_file.clone().unwrap();
    let untrusted = Some(pezate_ipc::warning::RUNNER_HOST_ID_UNTRUSTED.to_string());
    // Another owner than asked for.
    let mut other = e.opts.clone();
    other.runner_host_id_owner = uid().wrapping_add(1);
    let seen = e.seen.clone();
    let d = crate::start(other, move |_, _| Ok(Fake::new(seen))).unwrap();
    assert!(untrusted_warns(&d));
    assert!(!runner_warns(&d));
    assert_eq!(status(&d).host_id, RUNNER_ID);
    d.stop().unwrap();
    // Writable by group, then by others.
    for mode in [0o664, 0o646] {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        let d = e.start();
        assert!(untrusted_warns(&d), "{mode:o}");
        assert!(!runner_warns(&d), "{mode:o}");
        d.stop().unwrap();
    }
    // A symbolic link to a good file.
    let good = e.root.join("runner_host_id.good");
    std::fs::write(&good, format!("{RUNNER_ID}\n")).unwrap();
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::remove_file(&p).unwrap();
    std::os::unix::fs::symlink(&good, &p).unwrap();
    let d = e.start();
    assert!(untrusted_warns(&d));
    d.stop().unwrap();
    // A directory.
    std::fs::remove_file(&p).unwrap();
    std::fs::create_dir(&p).unwrap();
    let d = e.start();
    assert!(untrusted_warns(&d));
    assert!(!runner_warns(&d));
    // In the order of warning::ALL.
    let s = status(&d);
    let pos = |c: &str| pezate_ipc::warning::ALL.iter().position(|w| *w == c);
    let order: Vec<_> = s.warnings.iter().map(|w| pos(w)).collect();
    assert!(order.iter().all(Option::is_some), "{:?}", s.warnings);
    assert!(order.windows(2).all(|p| p[0] < p[1]), "{:?}", s.warnings);
    d.stop().unwrap();
    // Back in place: no warning.
    std::fs::remove_dir(&p).unwrap();
    put_runner_id(&e, RUNNER_ID);
    let d = e.start();
    assert!(!untrusted_warns(&d));
    assert!(!runner_warns(&d));
    d.stop().unwrap();
    // One daemon_start per start, each naming its warning; the id stays.
    assert_eq!(
        start_fields(&e),
        vec![
            None,
            untrusted.clone(),
            untrusted.clone(),
            untrusted.clone(),
            untrusted.clone(),
            untrusted,
            None
        ]
    );
    use pezate_exec_host::runner_host_id as rh;
    let reasons: Vec<_> = [
        None,
        Some(rh::WRONG_OWNER),
        Some(rh::WRITABLE),
        Some(rh::WRITABLE),
        Some(rh::LINK),
        Some(rh::NOT_FILE),
        None,
    ]
    .into_iter()
    .map(|r| r.map(String::from))
    .collect();
    assert_eq!(start_reasons(&e), reasons);
    assert_eq!(e.saved().host_id, RUNNER_ID);
}

#[test]
fn another_runner_host_id_refuses_a_start_mid_rotation_before_any_write() {
    let e = with_runner_file(env("rhid-rotating"));
    put_runner_id(&e, RUNNER_ID);
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    // Crashed right after recording a rotation: a start would finish it,
    // which writes the new log file and the state.
    let mut saved = e.saved();
    saved.log.rotating = Some(crate::audit::Rotating {
        file: "audit.1.jsonl".into(),
        genesis: saved.log.head.clone(),
    });
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
    let log_dir = e.root.join("log");
    let listing = |dir: &std::path::Path| {
        let mut v: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|x| x.unwrap().file_name())
            .collect();
        v.sort();
        v
    };
    let state_before = std::fs::read(e.state_path()).unwrap();
    let log_before = std::fs::read(e.log_path()).unwrap();
    let state_files = listing(&e.root.join("state"));
    let log_files = listing(&log_dir);
    put_runner_id(&e, &"f".repeat(32));
    let err = try_start(&e).err().expect("must refuse");
    assert_eq!(err.code, crate::server::RUNNER_HOST_ID_MISMATCH);
    assert_eq!(err.hint, Some(crate::server::RUNNER_HOST_ID_MISMATCH_HINT));
    // Nothing was written: the state's bytes, the log and both
    // directories are as they were, and the rotation is not finished.
    assert_eq!(std::fs::read(e.state_path()).unwrap(), state_before);
    assert_eq!(std::fs::read(e.log_path()).unwrap(), log_before);
    assert_eq!(listing(&e.root.join("state")), state_files);
    assert_eq!(listing(&log_dir), log_files);
    assert!(!log_dir.join("audit.1.jsonl").exists());
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        assert!(!e.run.join(k.dir()).join(k.file()).exists());
    }
    // With the id back, the start finishes the rotation as before.
    put_runner_id(&e, RUNNER_ID);
    let d = e.start();
    assert_eq!(status(&d).log.file, "audit.1.jsonl");
    d.stop().unwrap();
}

#[test]
fn a_first_start_without_a_usable_runner_file_makes_its_own_id() {
    // Missing.
    let e = with_runner_file(env("rhid-first-missing"));
    let d = e.start();
    let id = e.saved().host_id;
    assert!(host_id::is_host_id(&id));
    assert!(runner_warns(&d));
    d.stop().unwrap();
    // Group-writable: not adopted.
    let e = with_runner_file(env("rhid-first-bad"));
    put_runner_id(&e, RUNNER_ID);
    let p = e.opts.runner_host_id_file.clone().unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o664)).unwrap();
    let d = e.start();
    assert_ne!(e.saved().host_id, RUNNER_ID);
    assert!(untrusted_warns(&d));
    assert!(!runner_warns(&d));
    d.stop().unwrap();
}

/// A state written by a version before the root runner's file existed:
/// version 1, without the fields added since. The host id was made by
/// the executor; nothing in the state says whether it was adopted.
fn make_old_state(e: &Env) -> Vec<u8> {
    let mut v: serde_json::Value =
        serde_json::from_slice(&std::fs::read(e.state_path()).unwrap()).unwrap();
    v["v"] = serde_json::Value::from(1);
    let o = v.as_object_mut().unwrap();
    for f in [
        "notify_seq",
        "machine_id_sha256",
        "audit_notice_seq",
        "first_genesis",
    ] {
        o.remove(f);
    }
    // An older version saved no inner state before its first procedure;
    // this one saves the protective settings at its first start.
    let exec = o.insert("exec".into(), serde_json::Value::Null);
    let inner: serde_json::Value =
        serde_json::from_str(exec.as_ref().and_then(|x| x.as_str()).unwrap_or("{}")).unwrap();
    assert!(
        inner
            .get("plans")
            .is_none_or(|p| p.as_array().is_some_and(Vec::is_empty)),
        "{v}"
    );
    let bytes = serde_json::to_vec(&v).unwrap();
    std::fs::write(e.state_path(), &bytes).unwrap();
    bytes
}

/// An older state, then the runner's file: the package copies the
/// executor's own id into it (packaging/README, "Upgrade notes"), so the
/// start goes on and upgrades the state with that id. Another id in the
/// file is refused before the upgrade writes anything, and a following
/// start with another id is refused the same way.
#[test]
fn an_older_state_keeps_its_id_and_another_runner_id_writes_nothing() {
    let e = env("rhid-old");
    let d = e.start();
    let id = e.saved().host_id;
    d.stop().unwrap();
    let e = with_runner_file(e);
    let other = if id.starts_with('0') { "1" } else { "0" }.repeat(32);
    let listing = |dir: &std::path::Path| {
        let mut v: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|x| x.unwrap().file_name())
            .collect();
        v.sort();
        v
    };
    let refused = |e: &Env| {
        let state = std::fs::read(e.state_path()).unwrap();
        let log = std::fs::read(e.log_path()).unwrap();
        let state_files = listing(&e.root.join("state"));
        let log_files = listing(&e.root.join("log"));
        let err = try_start(e).err().expect("must refuse");
        assert_eq!(err.code, crate::server::RUNNER_HOST_ID_MISMATCH);
        assert_eq!(err.exit_code(), 7);
        assert_eq!(err.hint, Some(crate::server::RUNNER_HOST_ID_MISMATCH_HINT));
        assert_eq!(std::fs::read(e.state_path()).unwrap(), state);
        assert_eq!(std::fs::read(e.log_path()).unwrap(), log);
        assert_eq!(listing(&e.root.join("state")), state_files);
        assert_eq!(listing(&e.root.join("log")), log_files);
        for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
            assert!(!e.run.join(k.dir()).join(k.file()).exists());
        }
    };

    // An older state and another id: refused, and still version 1.
    let old = make_old_state(&e);
    put_runner_id(&e, &other);
    refused(&e);
    assert_eq!(std::fs::read(e.state_path()).unwrap(), old);

    // The executor's own id: it starts, keeps the id and upgrades.
    put_runner_id(&e, &id);
    let starts = start_fields(&e).len();
    let d = e.start();
    assert_eq!(status(&d).host_id, id);
    assert!(!runner_warns(&d));
    assert!(!untrusted_warns(&d));
    d.stop().unwrap();
    let saved = e.saved();
    assert_eq!(saved.v, crate::audit::SAVED_VERSION);
    assert_eq!(saved.host_id, id);
    assert_eq!(host_id::read_file(&e.opts.host_id_file, uid()).unwrap(), id);
    // One more daemon_start, with no runner host id field.
    assert_eq!(start_fields(&e).len(), starts + 1);
    assert_eq!(start_fields(&e).last(), Some(&None));

    // The following start with another id: refused, nothing written.
    put_runner_id(&e, &other);
    refused(&e);
    assert_eq!(e.saved().host_id, id);
    assert_eq!(start_fields(&e).len(), starts + 1);
}

/// A symbolic link at a directory on the way to the runner's file: a link,
/// so untrusted and not missing, while the id the state holds stays.
#[test]
fn a_link_on_the_way_to_the_runner_host_id_file_is_untrusted() {
    use pezate_exec_host::runner_host_id as rh;
    let e = with_runner_file(env("rhid-dirlink"));
    put_runner_id(&e, RUNNER_ID);
    e.start().stop().unwrap();
    // A good file in a real directory, read through links to it.
    let real = e.root.join("rhid-real");
    let sub = real.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::copy(
        e.opts.runner_host_id_file.as_ref().unwrap(),
        sub.join("host_id"),
    )
    .unwrap();
    std::fs::set_permissions(sub.join("host_id"), std::fs::Permissions::from_mode(0o644)).unwrap();
    // Read directly, it is good.
    let d = start_at(&e, &sub.join("host_id"));
    assert!(!runner_warns(&d));
    assert!(!untrusted_warns(&d));
    d.stop().unwrap();
    // The parent directory a link, then a directory higher up.
    let parent = e.root.join("rhid-parent");
    std::os::unix::fs::symlink(&sub, &parent).unwrap();
    let upper = e.root.join("rhid-upper");
    std::os::unix::fs::symlink(&real, &upper).unwrap();
    for p in [parent.join("host_id"), upper.join("sub").join("host_id")] {
        let d = start_at(&e, &p);
        assert!(untrusted_warns(&d), "{}", p.display());
        assert!(!runner_warns(&d), "{}", p.display());
        assert_eq!(status(&d).host_id, RUNNER_ID);
        d.stop().unwrap();
    }
    let untrusted = Some(pezate_ipc::warning::RUNNER_HOST_ID_UNTRUSTED.to_string());
    assert_eq!(
        start_fields(&e),
        vec![None, None, untrusted.clone(), untrusted]
    );
    let link = Some(rh::LINK.to_string());
    assert_eq!(start_reasons(&e), vec![None, None, link.clone(), link]);
    assert_eq!(e.saved().host_id, RUNNER_ID);
}

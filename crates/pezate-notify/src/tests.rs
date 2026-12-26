// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Runs of the notifier in temporary directories, with injected paths,
//! uids and times.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use pezate_plan_model::collect_status::{CollectStatus, SourceStatus, COLLECT_STATUS_SCHEMA};
use pezate_plan_model::notify::{
    AuditRef, Counts, Kind, Notification, FIRST_AUDIT_LOG, LOCAL_ID_BASE, NOTIFY_SCHEMA,
};
use pezate_plan_model::os_support::{OsSupport, ENDED, ENDING_SOON, OS_SUPPORT_SCHEMA, SUPPORTED};
use serde_json::Value;

use crate::channel::{journal_line, Channel, Delivered, Journal};
use crate::config;
use crate::cursor::{self, Cursor, CURSOR_SCHEMA};
use crate::event_kind;
use crate::run::{run, Report, Settings};
use crate::webhook::Webhook;

const H: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const HOST: &str = "0123456789abcdef0123456789abcdef";
/// 2026-11-24T03:00:00Z.
pub(crate) const NOW: i64 = 1_795_489_200;

static N: AtomicUsize = AtomicUsize::new(0);

pub(crate) struct Env {
    root: PathBuf,
    pub(crate) s: Settings,
    uid: u32,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Env {
    pub(crate) fn new(tag: &str) -> Env {
        let root = std::env::temp_dir().join(format!(
            "pezate-notify-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        for d in ["spool", "state", "status"] {
            fs::create_dir_all(root.join(d)).unwrap();
            fs::set_permissions(root.join(d), fs::Permissions::from_mode(0o750)).unwrap();
        }
        let uid = fs::metadata(&root).unwrap().uid();
        let s = Settings {
            spool_dir: root.join("spool"),
            exec_uid: Some(uid),
            audit_log: root.join("state/audit.jsonl"),
            audit_genesis: root.join("state/audit.genesis"),
            cursor: root.join("state/cursor.json"),
            own_uid: uid,
            collect_status: root.join("status/collect-status.json"),
            collect_uid: Some(uid),
            plan_status: root.join("status/plan-status.json"),
            plan_uid: Some(uid),
            host_id_file: root.join("host_id"),
            max_per_hour: 30,
            config_invalid: None,
            config_dropped_keys: Vec::new(),
            openat2_fallback: false,
            journal: false,
        };
        Env { root, s, uid }
    }

    fn spool_file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let p = self.s.spool_dir.join(name);
        fs::write(&p, bytes).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    /// The executor's host id file, as `bytes` with `mode`.
    fn host_file(&self, bytes: &[u8], mode: u32) {
        let p = &self.s.host_id_file;
        fs::write(p, bytes).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    pub(crate) fn spool(&self, n: &Notification) {
        self.spool_file(&format!("{}.json", n.id), &n.encode().unwrap(), 0o640);
    }

    fn status(&self, s: &CollectStatus) {
        let p = &self.s.collect_status;
        fs::write(p, s.encode().unwrap()).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// One run at `now`; the report and the lines delivered.
    fn run_at(&self, now: i64) -> (Report, Vec<String>) {
        let mut j = Journal::new(Vec::new(), true);
        let r = run(&self.s, now, &mut j).unwrap();
        let out = String::from_utf8(j.into_inner()).unwrap();
        (r, out.lines().map(str::to_string).collect())
    }

    /// The audit events, in order, as (event, data).
    pub(crate) fn events(&self) -> Vec<(String, Value)> {
        fs::read_to_string(&self.s.audit_log)
            .unwrap()
            .lines()
            .map(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                (v["event"].as_str().unwrap().to_string(), v["data"].clone())
            })
            .collect()
    }

    pub(crate) fn of(&self, event: &str) -> Vec<Value> {
        self.events()
            .into_iter()
            .filter(|(e, _)| e == event)
            .map(|(_, d)| d)
            .collect()
    }

    pub(crate) fn cursor(&self) -> Cursor {
        cursor::load(&self.s.cursor, self.uid).unwrap().unwrap()
    }
}

pub(crate) fn note(id: u64, kind: Kind, plan: &str) -> Notification {
    let state = kind.states()[0].to_string();
    Notification {
        schema: NOTIFY_SCHEMA.into(),
        id,
        time: "2026-11-24T02:59:00Z".into(),
        host_id: HOST.into(),
        kind,
        severity: kind.severity(),
        plan_id: Some(plan.into()),
        from: (kind == Kind::SecondCheckFailed).then(|| "verifying".to_string()),
        state: Some(state),
        codes: vec![],
        counts: Some(Counts {
            steps: 2,
            packages: 1,
        }),
        audit: AuditRef {
            log: FIRST_AUDIT_LOG.into(),
            seq: id,
            hash: H.into(),
        },
        included: None,
    }
}

pub(crate) fn done(id: u64) -> Notification {
    note(id, Kind::Done, &format!("pp-{id}"))
}

fn line(kind: &str, plan: &str, id: u64, prio: &str) -> String {
    format!("{prio}pezate-notify deliver kind={kind} plan_id={plan} id={id} channel=journal")
}

fn os(status: &str) -> OsSupport {
    OsSupport {
        schema: OS_SUPPORT_SCHEMA.into(),
        checked: "2026-11-24".into(),
        os: Some("ubuntu".into()),
        release: Some("noble".into()),
        eol: Some("2029-05-31".into()),
        eol_lts: None,
        eol_server: None,
        eol_esm: None,
        status: status.into(),
        reason: None,
    }
}

/// A status file: one source whose last success was `age` seconds before
/// [`NOW`], tried again an hour before [`NOW`] with `result`.
fn status(age: i64, result: &str, os_status: &str) -> CollectStatus {
    let ok = crate::clock::format(NOW - age);
    let attempt = if result == "written" {
        ok.clone()
    } else {
        crate::clock::format(NOW - 3600)
    };
    CollectStatus {
        schema: COLLECT_STATUS_SCHEMA.into(),
        written: attempt.clone(),
        sources: vec![SourceStatus {
            source: "ubuntu-usn".into(),
            last_attempt: attempt,
            last_success: Some(ok),
            last_result: result.into(),
            records: Some(7),
            newest_published: None,
            fetch_failures: None,
            fetch_last_failure: None,
            osv_upstream_old: None,
            osv_fallback: None,
            last_import: None,
            osv_first_fill: None,
            debian_counts: None,
        }],
        os_support: Some(os(os_status)),
        lang_osv_index: None,
        fetch_last_run: None,
    }
}

pub(crate) fn verify(e: &Env) {
    let genesis = pezate_auditlog::read_genesis(&e.s.audit_genesis).unwrap();
    let bytes = fs::read(&e.s.audit_log).unwrap();
    let sum = pezate_auditlog::verify(&bytes, Some(&genesis)).unwrap();
    assert!(sum.lines > 0);
    for (ev, _) in e.events() {
        assert!(event_kind::is_known(&ev), "{ev}");
    }
}

#[test]
fn first_run() {
    let e = Env::new("first");
    e.spool(&done(1));
    e.spool(&note(2, Kind::NeedsAttention, "pp-2"));
    // Other names are ignored.
    e.spool_file(".3.json.tmp", b"x", 0o640);
    e.spool_file("notes.txt", b"x", 0o640);
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1, 2]);
    assert_eq!(
        lines,
        vec![
            line("done", "pp-1", 1, "<5>"),
            line("needs_attention", "pp-2", 2, "<3>")
        ]
    );
    let ev = e.events();
    assert_eq!(ev[0].0, event_kind::AUDIT_GENESIS_CREATED);
    // No cursor reset on the first run, and no gap before the lowest.
    assert!(e.of(event_kind::NOTIFY_CURSOR_RESET).is_empty());
    assert!(e.of(event_kind::NOTIFY_GAP).is_empty());
    let sent = e.of(event_kind::NOTIFY_SENT);
    assert_eq!(
        sent[1],
        serde_json::json!({"id": 2, "kind": "needs_attention", "channel": "journal"})
    );
    let c = e.cursor();
    assert_eq!(c.schema, CURSOR_SCHEMA);
    assert_eq!(c.last_id, Some(2));
    assert_eq!(c.host_id.as_deref(), Some(HOST));
    assert_eq!(c.recent.len(), 2);
    assert_eq!(fs::metadata(&e.s.cursor).unwrap().mode() & 0o777, 0o600);
    // The spool is only read.
    let mut names: Vec<String> = fs::read_dir(&e.s.spool_dir)
        .unwrap()
        .map(|d| d.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, vec![".3.json.tmp", "1.json", "2.json", "notes.txt"]);
    verify(&e);
}

#[test]
fn a_first_run_on_an_empty_spool_and_a_missing_one() {
    let e = Env::new("empty");
    let (r, lines) = e.run_at(NOW);
    assert!(r.sent.is_empty() && lines.is_empty());
    assert_eq!(e.cursor().last_id, None);
    fs::remove_dir(&e.s.spool_dir).unwrap();
    let (r, _) = e.run_at(NOW + 60);
    assert!(r.sent.is_empty());
    assert_eq!(e.of(event_kind::NOTIFY_SPOOL_MISSING).len(), 1);
    verify(&e);
}

#[test]
fn the_cursor_advances() {
    let e = Env::new("advance");
    e.spool(&done(1));
    assert_eq!(e.run_at(NOW).0.sent, vec![1]);
    // Nothing new: nothing sent.
    assert!(e.run_at(NOW + 60).0.sent.is_empty());
    e.spool(&done(2));
    e.spool(&done(3));
    let (r, lines) = e.run_at(NOW + 120);
    assert_eq!(r.sent, vec![2, 3]);
    assert_eq!(lines[0], line("done", "pp-2", 2, "<5>"));
    assert_eq!(e.cursor().last_id, Some(3));
    // The executor pruned the old files; no gap, nothing again.
    fs::remove_file(e.s.spool_dir.join("1.json")).unwrap();
    assert!(e.run_at(NOW + 180).0.sent.is_empty());
    assert!(e.of(event_kind::NOTIFY_GAP).is_empty());
    verify(&e);
}

#[test]
fn a_gap_gives_notifications_lost() {
    let e = Env::new("gap");
    e.spool(&done(1));
    e.spool(&done(2));
    e.run_at(NOW);
    // A reboot emptied /run; the executor goes on from 5, then 9.
    for id in [1, 2] {
        fs::remove_file(e.s.spool_dir.join(format!("{id}.json"))).unwrap();
    }
    e.spool(&done(5));
    e.spool(&done(9));
    let (r, lines) = e.run_at(NOW + 60);
    assert_eq!(r.lost, 5);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1, 5, 9]);
    let gaps = e.of(event_kind::NOTIFY_GAP);
    assert_eq!(
        gaps,
        vec![
            serde_json::json!({"from": 3, "to": 4, "count": 2}),
            serde_json::json!({"from": 6, "to": 8, "count": 3}),
        ]
    );
    assert_eq!(
        lines[0],
        line("notifications_lost", "null", LOCAL_ID_BASE + 1, "<4>")
    );
    assert_eq!(e.cursor().next_local_id, LOCAL_ID_BASE + 2);
    verify(&e);
}

#[test]
fn the_lost_payload() {
    // The payload delivered for a gap, as a receiver gets it.
    struct Keep(Vec<Notification>);
    impl Channel for Keep {
        fn name(&self) -> &'static str {
            "journal"
        }
        fn deliver(&mut self, n: &Notification) -> Result<Delivered, String> {
            self.0.push(n.clone());
            Ok(Delivered::default())
        }
    }
    let e = Env::new("lostpayload");
    e.spool(&done(1));
    e.run_at(NOW);
    e.spool(&done(4));
    let mut k = Keep(Vec::new());
    run(&e.s, NOW + 60, &mut k).unwrap();
    let lost = &k.0[0];
    assert_eq!(lost.kind, Kind::NotificationsLost);
    assert_eq!(lost.codes, vec!["notify_gap", "lost_2"]);
    assert_eq!(lost.counts, None);
    assert_eq!(lost.host_id, HOST);
    assert_eq!(lost.time, "2026-11-24T03:01:00Z");
    assert!(lost.check().is_ok());
    // Its audit points at the notifier's notify_gap line.
    let ev = e.events();
    let (name, _) = &ev[usize::try_from(lost.audit.seq).unwrap()];
    assert_eq!(name, event_kind::NOTIFY_GAP);
    assert_eq!(lost.audit.log, "audit.jsonl");
    verify(&e);
}

#[test]
fn the_cursor_ahead_handles_nothing() {
    let e = Env::new("ahead");
    for id in 1..=5 {
        e.spool(&done(id));
    }
    e.run_at(NOW);
    for id in 1..=5 {
        fs::remove_file(e.s.spool_dir.join(format!("{id}.json"))).unwrap();
    }
    e.spool(&done(2));
    let (r, lines) = e.run_at(NOW + 60);
    assert!(r.sent.is_empty() && lines.is_empty());
    assert_eq!(
        e.of(event_kind::NOTIFY_CURSOR_AHEAD),
        vec![serde_json::json!({"cursor": 5, "highest": 2})]
    );
    assert_eq!(e.cursor().last_id, Some(5));
    verify(&e);
}

#[test]
fn refused_files_are_logged_and_skipped() {
    let e = Env::new("refused");
    e.spool(&done(1));
    // A link to a good file.
    let target = e.root.join("elsewhere.json");
    fs::write(&target, done(2).encode().unwrap()).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
    std::os::unix::fs::symlink(&target, e.s.spool_dir.join("2.json")).unwrap();
    // Too big.
    e.spool_file("3.json", &vec![b' '; 5000], 0o640);
    // Not JSON.
    e.spool_file("4.json", b"{", 0o640);
    // Canonical JSON that fails the check (wrong severity).
    let mut bad = done(5);
    bad.severity = pezate_plan_model::notify::Severity::Critical;
    let bytes = pezate_plan_model::canonical_of(&bad).unwrap();
    e.spool_file("5.json", &bytes, 0o640);
    // Readable by others.
    e.spool_file("6.json", &done(6).encode().unwrap(), 0o644);
    // Another id inside than in the name.
    e.spool_file("7.json", &done(70).encode().unwrap(), 0o640);
    // A kind the executor never makes.
    let mut fact = done(8);
    fact.kind = Kind::FeedStale;
    fact.severity = fact.kind.severity();
    fact.plan_id = None;
    fact.state = None;
    fact.counts = None;
    e.spool(&fact);
    // A directory.
    fs::create_dir(e.s.spool_dir.join("9.json")).unwrap();
    e.spool(&done(10));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1, 10]);
    assert_eq!(lines.len(), 2);
    assert_eq!(r.refused, 8);
    let refused: Vec<(String, String)> = e
        .of(event_kind::NOTIFY_REFUSED)
        .iter()
        .map(|d| {
            (
                d["file"].as_str().unwrap().to_string(),
                d["code"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want = [
        ("2.json", "link"),
        ("3.json", "too_large"),
        ("4.json", "bad_json"),
        ("5.json", "bad_notify_severity"),
        ("6.json", "bad_mode"),
        ("7.json", "id_mismatch"),
        ("8.json", "not_plan_kind"),
        ("9.json", "not_regular_file"),
    ];
    assert_eq!(
        refused,
        want.iter()
            .map(|(f, c)| (f.to_string(), c.to_string()))
            .collect::<Vec<_>>()
    );
    // Refused files are not gaps, and are not tried again.
    assert!(e.of(event_kind::NOTIFY_GAP).is_empty());
    assert_eq!(e.cursor().last_id, Some(10));
    assert_eq!(e.run_at(NOW + 60).0.refused, 0);
    verify(&e);
}

/// The executor's `paused` (not about a plan) is read from the spool and
/// sent like a plan's payload.
#[test]
fn a_paused_payload_from_the_spool_is_sent() {
    let e = Env::new("paused");
    let mut p = done(1);
    p.kind = Kind::Paused;
    p.severity = p.kind.severity();
    p.plan_id = None;
    p.state = None;
    p.from = None;
    p.counts = None;
    p.codes = vec![pezate_plan_model::notify::PAUSED_BY_PERSON.into()];
    e.spool(&p);
    let (r, _) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1]);
    assert_eq!(r.refused, 0);
}

#[test]
fn a_file_of_another_owner_is_refused() {
    let e = Env::new("owner");
    e.spool(&done(1));
    let sp = crate::spool::open(&e.s.spool_dir, e.uid).unwrap();
    assert_eq!(sp.ids, vec![1]);
    assert!(sp.read(1).is_ok());
    let sp = sp.with_owner(e.uid + 1);
    assert_eq!(sp.read(1), Err("wrong_owner"));
    assert_eq!(sp.read(2), Err("vanished"));
}

#[test]
fn a_bad_spool_directory_is_refused() {
    let e = Env::new("baddir");
    e.spool(&done(1));
    let mut s = e.s.clone();
    s.exec_uid = Some(e.uid + 1);
    let mut j = Journal::new(Vec::new(), true);
    let r = run(&s, NOW, &mut j).unwrap();
    assert!(r.sent.is_empty());
    s.exec_uid = None;
    run(&s, NOW, &mut j).unwrap();
    fs::set_permissions(&e.s.spool_dir, fs::Permissions::from_mode(0o770)).unwrap();
    run(&e.s, NOW, &mut j).unwrap();
    let link = e.root.join("spool-link");
    std::os::unix::fs::symlink(&e.s.spool_dir, &link).unwrap();
    s.spool_dir = link;
    s.exec_uid = Some(e.uid);
    run(&s, NOW, &mut j).unwrap();
    let codes: Vec<String> = e
        .of(event_kind::NOTIFY_SPOOL_REFUSED)
        .iter()
        .map(|d| d["code"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        codes,
        vec![
            "spool_wrong_owner",
            "no_exec_user",
            "spool_writable_by_others",
            "spool_link"
        ]
    );
    assert!(j.into_inner().is_empty());
    verify(&e);
}

#[test]
fn feed_stale_once_per_day() {
    let e = Env::new("stale");
    e.host_file(format!("{HOST}\n").as_bytes(), 0o644);
    // Fresh: nothing.
    e.status(&status(3600, "written", SUPPORTED));
    assert!(e.run_at(NOW).0.sent.is_empty());
    // Three days old, the collector failing: told once.
    e.status(&status(3 * 86_400, "too_deep", SUPPORTED));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1]);
    assert_eq!(
        lines,
        vec![line("feed_stale", "null", LOCAL_ID_BASE + 1, "<4>")]
    );
    assert_eq!(
        e.of(event_kind::NOTIFY_FACT),
        vec![serde_json::json!({"kind": "feed_stale", "codes": ["too_deep"]})]
    );
    // Not again within 24 hours.
    for t in [NOW + 3600, NOW + 23 * 3600] {
        assert!(e.run_at(t).0.sent.is_empty());
    }
    assert_eq!(e.of(event_kind::NOTIFY_FACT).len(), 1);
    // Again after 24 hours.
    assert_eq!(e.run_at(NOW + 24 * 3600).0.sent, vec![LOCAL_ID_BASE + 2]);
    // Fresh again clears it, so the next stale is told at once.
    e.status(&status(60, "written", SUPPORTED));
    e.run_at(NOW + 25 * 3600);
    assert_eq!(e.cursor().facts.feed_stale, None);
    e.status(&status(3 * 86_400, "written", SUPPORTED));
    assert_eq!(e.run_at(NOW + 26 * 3600).0.sent, vec![LOCAL_ID_BASE + 3]);
    verify(&e);
}

/// `status` whose source's last import, at its last attempt, skipped
/// `skipped` notices for `code`, `kernel` of them for the kernel.
fn skipping(skipped: u64, code: Option<&str>, kernel: Option<u64>) -> CollectStatus {
    let mut s = status(60, "written", SUPPORTED);
    s.sources[0].last_import = Some(pezate_plan_model::collect_status::LastImport {
        at: s.sources[0].last_attempt.clone(),
        skipped,
        skipped_code: code.map(Into::into),
        kernel_skipped: kernel,
    });
    s
}

/// Skipped notices are told as `osv_records_skipped`, a warning with
/// counts and codes only, at most once per 24 hours while they are
/// skipped; a run with none clears it, so the next is told at once.
#[test]
fn osv_records_skipped_once_per_day() {
    let e = Env::new("skipped");
    e.host_file(format!("{HOST}\n").as_bytes(), 0o644);
    // Nothing skipped: nothing told.
    e.status(&skipping(0, None, None));
    assert!(e.run_at(NOW).0.sent.is_empty());
    assert_eq!(e.cursor().facts.osv_records_skipped, None);
    // Kernel notices among them.
    e.status(&skipping(3, Some("too_many_cves"), Some(2)));
    let (r, lines) = e.run_at(NOW + 60);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1]);
    assert_eq!(
        lines,
        vec![line(
            "osv_records_skipped",
            "null",
            LOCAL_ID_BASE + 1,
            "<4>"
        )]
    );
    assert_eq!(
        e.of(event_kind::NOTIFY_FACT),
        vec![serde_json::json!({"kind": "osv_records_skipped", "codes":
            ["too_many_cves", "skipped_3", "kernel_notices_skipped", "kernel_2"]})]
    );
    // Not again within 24 hours, while they are still skipped.
    for t in [NOW + 3600, NOW + 24 * 3600 - 1] {
        assert!(e.run_at(t).0.sent.is_empty(), "{t}");
    }
    assert_eq!(e.of(event_kind::NOTIFY_FACT).len(), 1);
    // Again after 24 hours.
    assert_eq!(
        e.run_at(NOW + 24 * 3600 + 60).0.sent,
        vec![LOCAL_ID_BASE + 2]
    );
    // A run with nothing skipped clears it; the next skip is told at once.
    e.status(&skipping(0, None, None));
    e.run_at(NOW + 25 * 3600);
    assert_eq!(e.cursor().facts.osv_records_skipped, None);
    e.status(&skipping(1, Some("record_too_large"), None));
    assert_eq!(e.run_at(NOW + 26 * 3600).0.sent, vec![LOCAL_ID_BASE + 3]);
    let facts = e.of(event_kind::NOTIFY_FACT);
    assert_eq!(
        facts[2]["codes"],
        serde_json::json!(["record_too_large", "skipped_1"])
    );
    verify(&e);
}

#[test]
fn os_support_ending() {
    let e = Env::new("os");
    e.host_file(HOST.as_bytes(), 0o644);
    e.status(&status(60, "written", ENDING_SOON));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1]);
    assert_eq!(
        lines,
        vec![line("os_support_ending", "null", LOCAL_ID_BASE + 1, "<4>")]
    );
    assert!(e.run_at(NOW + 3600).0.sent.is_empty());
    e.status(&status(60, "written", ENDED));
    e.run_at(NOW + 25 * 3600);
    let facts = e.of(event_kind::NOTIFY_FACT);
    assert_eq!(
        facts[0]["codes"],
        serde_json::json!(["os_support_ending_soon"])
    );
    assert_eq!(facts[1]["codes"], serde_json::json!(["os_support_ended"]));
    verify(&e);
}

#[test]
fn facts_without_a_host_id_and_a_refused_status() {
    let e = Env::new("nohost");
    e.status(&status(3 * 86_400, "written", SUPPORTED));
    let (r, _) = e.run_at(NOW);
    assert!(r.sent.is_empty());
    assert_eq!(r.failed, 1);
    let f = e.of(event_kind::NOTIFY_SEND_FAILED);
    assert_eq!(f[0]["code"], "host_id_unknown");
    assert_eq!(f[0]["reason"], "host_id_unreadable");
    // Not delivered, so tried again on the next run.
    assert_eq!(e.cursor().facts.feed_stale, None);
    // A status file writable by others is refused.
    fs::set_permissions(&e.s.collect_status, fs::Permissions::from_mode(0o666)).unwrap();
    e.run_at(NOW + 60);
    assert_eq!(
        e.of(event_kind::COLLECT_STATUS_REFUSED),
        vec![serde_json::json!({"code": "writable_by_others"})]
    );
    verify(&e);
}

#[test]
fn the_same_plan_and_kind_is_collapsed() {
    let e = Env::new("collapse");
    e.spool(&done(1));
    // The same kind and plan again, and in the same run.
    e.spool(&note(2, Kind::Done, "pp-1"));
    // The same plan, another kind: delivered.
    e.spool(&note(3, Kind::NeedsAttention, "pp-1"));
    let (r, _) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1, 3]);
    assert_eq!(r.collapsed, 1);
    assert_eq!(
        e.of(event_kind::NOTIFY_SUPPRESSED),
        vec![serde_json::json!({"count": 1, "reason": "collapsed"})]
    );
    // Within ten minutes in a later run: collapsed; after: delivered.
    e.spool(&note(4, Kind::Done, "pp-1"));
    assert_eq!(e.run_at(NOW + 599).0.collapsed, 1);
    e.spool(&note(5, Kind::Done, "pp-1"));
    assert_eq!(e.run_at(NOW + 600).0.sent, vec![5]);
    verify(&e);
}

#[test]
fn the_hourly_limit() {
    let mut e = Env::new("limit");
    e.s.max_per_hour = 3;
    for id in 1..=5 {
        e.spool(&done(id));
    }
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1, 2, 3]);
    assert_eq!(lines.len(), 3);
    assert_eq!(r.over_limit, 2);
    assert_eq!(
        e.of(event_kind::NOTIFY_SUPPRESSED),
        vec![serde_json::json!({"count": 2, "reason": "hourly_limit"})]
    );
    // Still within the hour.
    e.spool(&done(6));
    assert_eq!(e.run_at(NOW + 3599).0.over_limit, 1);
    // An hour later there is room again; the held-back ones are not sent,
    // but how many is told first.
    e.spool(&done(7));
    assert_eq!(e.run_at(NOW + 3600).0.sent, vec![LOCAL_ID_BASE + 1, 7]);
    assert_eq!(e.cursor().recent.len(), 2);
    verify(&e);
}

/// A payload of `kind` about plan `pp-<id>`.
fn planned(id: u64, kind: Kind) -> Notification {
    note(id, kind, &format!("pp-{id}"))
}

#[test]
fn failures_and_rollbacks_are_sent_over_the_limit() {
    let mut e = Env::new("always");
    e.s.max_per_hour = 2;
    e.spool(&done(1));
    e.spool(&done(2));
    // The limit is reached; these still go out.
    e.spool(&planned(3, Kind::NeedsAttention));
    e.spool(&planned(4, Kind::RolledBack));
    e.spool(&planned(5, Kind::SecondCheckFailed));
    e.spool(&planned(6, Kind::AwaitingReboot));
    // An ordinary kind is still held back.
    e.spool(&done(7));
    e.spool(&note(8, Kind::AwaitingApproval, "pp-8"));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(lines.len(), 6);
    assert_eq!(r.over_limit, 2);
    assert!(lines[2].contains("kind=needs_attention"), "{}", lines[2]);
    assert!(lines[3].contains("kind=rolled_back"), "{}", lines[3]);
    assert!(
        lines[4].contains("kind=second_check_failed"),
        "{}",
        lines[4]
    );
    // They are kept in the cursor but do not count towards the limit, and
    // are not collapsed.
    let c = e.cursor();
    assert_eq!(c.recent.len(), 6);
    assert_eq!(c.held_back, 2);
    e.spool(&note(9, Kind::RolledBack, "pp-4"));
    e.spool(&done(10));
    let (r, _) = e.run_at(NOW + 60);
    assert_eq!(r.sent, vec![9]);
    assert_eq!(r.over_limit, 1);
    // The critical severity is always sent, whatever the kind.
    for k in Kind::ALL {
        if k.severity() == pezate_plan_model::notify::Severity::Critical {
            assert!(crate::limit::always_sent(*k), "{k:?}");
        }
    }
    for k in [
        Kind::Done,
        Kind::AwaitingApproval,
        Kind::Failed,
        Kind::FeedStale,
    ] {
        assert!(!crate::limit::always_sent(k), "{k:?}");
    }
    assert!(!crate::limit::always_sent(Kind::NotificationsHeldBack));
    verify(&e);
}

#[test]
fn the_cursor_keeps_the_deliveries_that_count() {
    use crate::cursor::Sent;
    use crate::limit::{Limiter, Verdict};
    let sent = |kind: Kind, t: i64| Sent {
        kind,
        plan_id: None,
        time: crate::clock::format(t),
    };
    let recent = vec![
        sent(Kind::Done, NOW - 30),
        sent(Kind::RolledBack, NOW - 20),
        sent(Kind::Done, NOW - 10),
    ];
    let l = Limiter::new(&recent, 2, NOW);
    let kept: Vec<Kind> = l.into_recent(2).into_iter().map(|s| s.kind).collect();
    assert_eq!(kept, vec![Kind::Done, Kind::Done]);
    // Two that count fill a limit of 2; the rollback does not.
    let l = Limiter::new(&recent, 2, NOW);
    assert_eq!(l.check(Kind::Failed, None), Verdict::OverLimit);
    assert!(!l.may_tell_held_back());
    let l = Limiter::new(&recent, 3, NOW);
    assert_eq!(l.check(Kind::Failed, None), Verdict::Deliver);
    assert!(l.may_tell_held_back());
}

/// The codes of the `notifications_held_back` payloads made, from the
/// audit log's `notify_fact` lines.
fn held_back_facts(e: &Env) -> Vec<Value> {
    e.of(event_kind::NOTIFY_FACT)
        .into_iter()
        .filter(|d| d["kind"] == "notifications_held_back")
        .map(|d| d["codes"].clone())
        .collect()
}

#[test]
fn the_held_back_count_is_told_once() {
    let mut e = Env::new("heldback");
    e.s.max_per_hour = 2;
    for id in 1..=5 {
        e.spool(&done(id));
    }
    let (r, _) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1, 2]);
    assert_eq!(e.cursor().held_back, 3);
    // Still no room: one more is held back, nothing is told yet.
    e.spool(&done(6));
    let (r, _) = e.run_at(NOW + 1800);
    assert!(r.sent.is_empty());
    assert_eq!(e.cursor().held_back, 4);
    assert!(held_back_facts(&e).is_empty());
    // The window moved on: the count is told first, once, then the next.
    e.spool(&done(7));
    let (r, lines) = e.run_at(NOW + 3600);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1, 7]);
    assert!(
        lines[0].contains("kind=notifications_held_back"),
        "{}",
        lines[0]
    );
    assert_eq!(
        held_back_facts(&e),
        vec![serde_json::json!(["hourly_limit", "held_back_4"])]
    );
    assert_eq!(e.cursor().held_back, 0);
    // Later runs with room tell nothing more.
    let (r, _) = e.run_at(NOW + 3660);
    assert!(r.sent.is_empty());
    assert_eq!(held_back_facts(&e).len(), 1);
    verify(&e);
}

#[test]
fn the_held_back_count_starts_again_with_the_window() {
    let mut e = Env::new("heldwindow");
    e.s.max_per_hour = 1;
    e.spool(&done(1));
    e.spool(&done(2));
    e.run_at(NOW);
    assert_eq!(e.cursor().held_back, 1);
    // Next window: the count of 1 is told; it takes the only room, so
    // the next two are held back and counted from 0.
    e.spool(&done(3));
    e.spool(&done(4));
    let (r, _) = e.run_at(NOW + 3600);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1]);
    assert_eq!(e.cursor().held_back, 2);
    // No room until the hour is over.
    let (r, _) = e.run_at(NOW + 7199);
    assert!(r.sent.is_empty());
    let (r, _) = e.run_at(NOW + 7200);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 2]);
    assert_eq!(e.cursor().held_back, 0);
    assert_eq!(
        held_back_facts(&e),
        vec![
            serde_json::json!(["hourly_limit", "held_back_1"]),
            serde_json::json!(["hourly_limit", "held_back_2"]),
        ]
    );
    verify(&e);
}

#[test]
fn an_old_cursor_without_held_back_still_reads() {
    let e = Env::new("oldheld");
    e.spool(&done(1));
    e.run_at(NOW);
    let text = fs::read_to_string(&e.s.cursor).unwrap();
    assert!(!text.contains("held_back"), "{text}");
    assert_eq!(e.cursor().held_back, 0);
}

#[test]
fn the_default_limit_is_thirty() {
    assert_eq!(crate::limit::MAX_PER_HOUR, 30);
    let e = Env::new("thirty");
    for id in 1..=40 {
        e.spool(&done(id));
    }
    let (r, _) = e.run_at(NOW);
    assert_eq!(r.sent.len(), 30);
    assert_eq!(r.over_limit, 10);
}

#[test]
fn the_audit_chain_verifies_across_runs_and_refuses_a_cut() {
    let e = Env::new("chain");
    e.spool(&done(1));
    e.run_at(NOW);
    e.spool(&done(3));
    e.run_at(NOW + 60);
    verify(&e);
    let lines = e.events().len();
    assert!(lines >= 4, "{lines}");
    // Every line carries the run's time.
    let text = fs::read_to_string(&e.s.audit_log).unwrap();
    assert!(text.contains("\"ts\":\"2026-11-24T03:01:00Z\""));
    // A deleted log is never started again.
    fs::remove_file(&e.s.audit_log).unwrap();
    let mut j = Journal::new(Vec::new(), true);
    let err = run(&e.s, NOW + 120, &mut j).unwrap_err();
    assert!(err.contains("log_missing"), "{err}");
    // Only the log: refused too.
    fs::remove_file(&e.s.audit_genesis).unwrap();
    fs::write(&e.s.audit_log, b"").unwrap();
    fs::set_permissions(&e.s.audit_log, fs::Permissions::from_mode(0o600)).unwrap();
    let err = run(&e.s, NOW + 120, &mut j).unwrap_err();
    assert!(err.contains("genesis_missing"), "{err}");
}

#[test]
fn a_bad_cursor_is_reset() {
    let e = Env::new("cursor");
    e.spool(&done(1));
    e.run_at(NOW);
    // Readable by others: refused, the run starts over (and the receiver
    // drops the repeated id).
    fs::set_permissions(&e.s.cursor, fs::Permissions::from_mode(0o644)).unwrap();
    let (r, _) = e.run_at(NOW + 3600);
    assert_eq!(r.sent, vec![1]);
    // Missing while the log exists.
    fs::remove_file(&e.s.cursor).unwrap();
    e.run_at(NOW + 7200);
    // Not canonical.
    fs::write(&e.s.cursor, b"{ }").unwrap();
    fs::set_permissions(&e.s.cursor, fs::Permissions::from_mode(0o600)).unwrap();
    e.run_at(NOW + 10_800);
    let codes: Vec<Value> = e
        .of(event_kind::NOTIFY_CURSOR_RESET)
        .into_iter()
        .map(|d| d["code"].clone())
        .collect();
    assert_eq!(codes, vec!["bad_mode", "cursor_missing", "bad_json"]);
    // A cursor that fails its checks.
    let c = Cursor {
        next_local_id: 5,
        ..Cursor::default()
    };
    assert_eq!(c.check(), Err("bad_cursor"));
    let c = Cursor {
        host_id: Some("WEB01".into()),
        ..Cursor::default()
    };
    assert_eq!(c.encode(), Err("bad_cursor"));
    verify(&e);
}

#[test]
fn journal_line_text() {
    let n = note(7, Kind::SecondCheckFailed, "pp-1");
    assert_eq!(
        journal_line(&n, "journal", true),
        "<4>pezate-notify deliver kind=second_check_failed plan_id=pp-1 id=7 channel=journal"
    );
    assert_eq!(
        journal_line(&n, "stderr", false),
        "pezate-notify deliver kind=second_check_failed plan_id=pp-1 id=7 channel=stderr"
    );
    let mut j = Journal::new(Vec::new(), false);
    assert_eq!(j.name(), "stderr");
    j.deliver(&done(1)).unwrap();
    assert_eq!(
        String::from_utf8(j.into_inner()).unwrap(),
        "pezate-notify deliver kind=done plan_id=pp-1 id=1 channel=stderr\n"
    );
    // A payload that fails the check is never written.
    let mut bad = done(1);
    bad.severity = pezate_plan_model::notify::Severity::Critical;
    let mut j = Journal::new(Vec::new(), true);
    assert_eq!(j.deliver(&bad), Err("bad_notify_severity".to_string()));
    assert!(j.into_inner().is_empty());
    for (k, p) in [
        (Kind::AwaitingApproval, "<5>"),
        (Kind::RolledBack, "<4>"),
        (Kind::NeedsAttention, "<3>"),
    ] {
        let n = note(1, k, "pp-1");
        assert!(journal_line(&n, "journal", true).starts_with(p));
    }
}

/// A done payload with check marks: the journal line adds their number
/// and the fixed command, never the words; other kinds and a done payload
/// without marks add nothing.
#[test]
fn journal_line_of_a_done_payload_with_warnings() {
    let mut n = done(2);
    n.codes = vec![
        "x_code".to_string(),
        "unit_stopped_failed".to_string(),
        "unit_can_be_triggered".to_string(),
    ];
    assert_eq!(
        journal_line(&n, "journal", true),
        "<5>pezate-notify deliver kind=done plan_id=pp-2 id=2 channel=journal \
         warnings=2 see=\"pezate status pp-2\""
    );
    let mut j = Journal::new(Vec::new(), false);
    j.deliver(&n).unwrap();
    assert_eq!(
        String::from_utf8(j.into_inner()).unwrap(),
        "pezate-notify deliver kind=done plan_id=pp-2 id=2 channel=stderr \
         warnings=2 see=\"pezate status pp-2\"\n"
    );
    n.codes = vec!["x_code".to_string()];
    assert_eq!(
        journal_line(&n, "journal", true),
        line("done", "pp-2", 2, "<5>")
    );
    // Only a done payload's marks are warnings.
    let mut r = note(3, Kind::RolledBack, "pp-3");
    r.codes = vec!["unit_can_be_triggered".to_string()];
    assert!(!journal_line(&r, "journal", true).contains("warnings="));
    let mut k = note(4, Kind::KeptAsIs, "pp-4");
    k.codes = vec!["unit_masked".to_string()];
    assert!(!journal_line(&k, "journal", true).contains("warnings="));
}

/// When more webhook deliveries wait than the cursor keeps, the least
/// severe are given up first (the oldest first among them): a payload
/// that needs a person, or about a rollback, stays even when it is the
/// oldest.
#[test]
fn a_full_retry_list_gives_up_the_least_severe_first() {
    use crate::cursor::MAX_PENDING;
    /// A webhook stand-in that is always down (no network).
    struct Down;
    impl Channel for Down {
        fn name(&self) -> &'static str {
            "webhook"
        }
        fn deliver(&mut self, _: &Notification) -> Result<Delivered, String> {
            Err("http_status".to_string())
        }
        fn retries(&self) -> Option<u32> {
            Some(3)
        }
    }
    let e = Env::new("pendingfull");
    // The oldest: one critical, one rollback; then more done payloads
    // than the list keeps; then one more warning.
    e.spool(&note(1, Kind::NeedsAttention, "pp-1"));
    e.spool(&note(2, Kind::RolledBack, "pp-2"));
    let last = u64::try_from(MAX_PENDING).unwrap() + 3;
    for id in 3..last {
        e.spool(&done(id));
    }
    e.spool(&note(last, Kind::Failed, &format!("pp-{last}")));
    let r = run(&e.s, NOW, &mut Down).unwrap();
    assert_eq!(r.pending, MAX_PENDING);
    let gave_up: Vec<(u64, String)> = e
        .of(event_kind::NOTIFY_GAVE_UP)
        .iter()
        .map(|d| {
            assert_eq!(d["code"], "pending_full");
            (
                d["id"].as_u64().unwrap(),
                d["kind"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    // Three over the list: the three oldest done payloads.
    assert_eq!(
        gave_up,
        vec![(3, "done".into()), (4, "done".into()), (5, "done".into())]
    );
    let kept: Vec<u64> = e.cursor().pending.iter().map(|p| p.payload.id).collect();
    assert_eq!(kept[..2], [1, 2]);
    assert_eq!(kept.last(), Some(&last));
    assert_eq!(kept.len(), MAX_PENDING);
    verify(&e);
}

#[test]
fn a_failed_delivery_is_logged() {
    struct Broken;
    impl Channel for Broken {
        fn name(&self) -> &'static str {
            "journal"
        }
        fn deliver(&mut self, _: &Notification) -> Result<Delivered, String> {
            Err("journal_write_failed".to_string())
        }
    }
    let e = Env::new("broken");
    e.spool(&done(1));
    let r = run(&e.s, NOW, &mut Broken).unwrap();
    assert_eq!(r.failed, 1);
    assert_eq!(
        e.of(event_kind::NOTIFY_SEND_FAILED),
        vec![
            serde_json::json!({"id": 1, "kind": "done", "channel": "journal",
                                "code": "journal_write_failed"})
        ]
    );
    verify(&e);
}

#[test]
fn paths_are_used_as_given() {
    // The settings name every path; nothing outside the temporary
    // directory is touched.
    let e = Env::new("paths");
    e.run_at(NOW);
    for p in [&e.s.audit_log, &e.s.audit_genesis, &e.s.cursor] {
        assert!(p.starts_with(&e.root));
        assert!(Path::new(p).exists());
    }
}

/// Until a spool payload gave a host id, the notifier's own payloads take
/// it from the executor's published file, read strictly: each bad case is
/// a failed send with the refusal as `reason`, and the fact is tried
/// again; a good file is used; then the spool's id wins over the file.
#[test]
fn host_id_file_is_read_strictly() {
    let e = Env::new("hostfile");
    e.status(&status(3 * 86_400, "written", SUPPORTED));
    let mut t = NOW;
    let mut refused = |e: &Env, reason: &str| {
        let before = if e.s.audit_log.exists() {
            e.of(event_kind::NOTIFY_SEND_FAILED).len()
        } else {
            0
        };
        let (r, lines) = e.run_at(t);
        t += 60;
        assert!(r.sent.is_empty(), "{reason}");
        assert!(lines.is_empty(), "{reason}");
        let f = e.of(event_kind::NOTIFY_SEND_FAILED);
        assert_eq!(f.len(), before + 1, "{reason}");
        assert_eq!(f[before]["code"], "host_id_unknown");
        assert_eq!(f[before]["reason"], reason);
        assert_eq!(e.cursor().facts.feed_stale, None, "{reason}");
    };
    let good = format!("{HOST}\n");
    // A link to a good file.
    let real = e.root.join("host_id.real");
    fs::write(&real, &good).unwrap();
    fs::set_permissions(&real, fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&real, &e.s.host_id_file).unwrap();
    refused(&e, "host_id_not_file");
    fs::remove_file(&e.s.host_id_file).unwrap();
    // Writable by group or others.
    for mode in [0o664, 0o646] {
        e.host_file(good.as_bytes(), mode);
        refused(&e, "host_id_writable");
    }
    // Too long, and bad hex.
    e.host_file(format!("{good}{}", "0".repeat(40)).as_bytes(), 0o644);
    refused(&e, "host_id_invalid");
    for bad in [HOST.to_uppercase(), format!(" {good}"), "g".repeat(32)] {
        e.host_file(bad.as_bytes(), 0o644);
        refused(&e, "host_id_invalid");
    }
    // Another owner (the executor's uid is faked), and no executor user.
    e.host_file(good.as_bytes(), 0o644);
    let mut other = Env::new("hostfile-owner");
    other.s.exec_uid = Some(e.uid.wrapping_add(1));
    other.s.host_id_file = e.s.host_id_file.clone();
    other.status(&status(3 * 86_400, "written", SUPPORTED));
    refused(&other, "host_id_wrong_owner");
    other.s.exec_uid = None;
    refused(&other, "host_id_wrong_owner");
    // A good file: delivered with that id.
    let (r, _) = e.run_at(t);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1]);
    assert!(e.cursor().facts.feed_stale.is_some());
    verify(&e);
    verify(&other);
}

/// Once a spool payload was accepted, its host id is used and the file is
/// not read at all (even a refused one).
#[test]
fn the_spool_host_id_comes_before_the_file() {
    let e = Env::new("hostorder");
    e.spool(&done(1));
    e.run_at(NOW);
    assert_eq!(e.cursor().host_id.as_deref(), Some(HOST));
    e.host_file(b"not a host id", 0o666);
    e.status(&status(3 * 86_400, "written", SUPPORTED));
    let (r, _) = e.run_at(NOW + 60);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1]);
    assert!(e.of(event_kind::NOTIFY_SEND_FAILED).is_empty());
    verify(&e);
}

/// A directory standing for `/etc/pezate`, with `pezate.toml` holding
/// `notify` as its `[notify]` table, `notify.d` (0750) with a good URL and
/// key file (0640), and a group file naming the test's own gid as
/// `pezate-notify`.
struct Etc {
    root: PathBuf,
    uid: u32,
}

impl Drop for Etc {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

impl Etc {
    fn new(tag: &str, notify: &str) -> Etc {
        let root = std::env::temp_dir().join(format!(
            "pezate-notify-etc-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/notify.d")).unwrap();
        fs::set_permissions(root.join("etc"), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(root.join("etc/notify.d"), fs::Permissions::from_mode(0o750)).unwrap();
        let m = fs::metadata("/proc/self").unwrap();
        fs::write(
            root.join("group"),
            format!("root:x:0:\npezate-notify:x:{}:\n", m.gid()),
        )
        .unwrap();
        let e = Etc { root, uid: m.uid() };
        e.put("pezate.toml", &format!("[notify]\n{notify}\n"), 0o644);
        e.put(
            "notify.d/webhook.url",
            "https://hooks.example.org/services/x\n",
            0o640,
        );
        e.put("notify.d/webhook.key", &"ab".repeat(32), 0o640);
        e
    }

    fn put(&self, rel: &str, text: &str, mode: u32) {
        let p = self.root.join("etc").join(rel);
        fs::write(&p, text).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn load(&self) -> config::Loaded {
        config::load(
            self.root.join("etc").to_str().unwrap(),
            self.uid,
            &self.root.join("group"),
        )
    }
}

const WEBHOOK_ON: &str = "webhook = true\nallowed_hosts = [\"hooks.example.org\"]";

#[test]
fn max_per_hour_comes_from_the_config() {
    let etc = Etc::new("max", "max_per_hour = 2");
    let loaded = etc.load();
    assert_eq!(loaded.max_per_hour, 2);
    assert!(loaded.webhook.is_none() && loaded.invalid.is_none());
    let mut e = Env::new("maxcfg");
    e.s.max_per_hour = loaded.max_per_hour;
    for id in 1..=5 {
        e.spool(&done(id));
    }
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1, 2]);
    assert_eq!(lines.len(), 2);
    assert_eq!(r.over_limit, 3);
    // The largest setting fits in the cursor.
    let etc = Etc::new("max600", "max_per_hour = 600");
    assert_eq!(etc.load().max_per_hour, 600);
    assert_eq!(cursor::MAX_RECENT, 600);
}

#[test]
fn defaults_without_notify_keys() {
    let etc = Etc::new("defaults", "");
    let loaded = etc.load();
    assert_eq!(loaded.max_per_hour, 30);
    assert!(loaded.webhook.is_none() && loaded.invalid.is_none());
}

#[test]
fn an_unusable_config_keeps_the_journal() {
    // Missing, refused by its checks, or not valid: the defaults, and the
    // reason is logged; the journal still delivers.
    let etc = Etc::new("unusable", "max_per_hour = 2");
    fs::remove_file(etc.root.join("etc/pezate.toml")).unwrap();
    let missing = etc.load();
    assert_eq!(
        missing.invalid,
        Some(config::Invalid {
            code: "config_unreadable",
            field: None,
            reason: Some("not_found"),
        })
    );
    assert_eq!(missing.max_per_hour, 30);
    etc.put("pezate.toml", "[notify]\nmax_per_hour = 2\n", 0o666);
    assert_eq!(
        etc.load().invalid.map(|i| i.reason),
        Some(Some("writable_by_others"))
    );
    etc.put("pezate.toml", "[notify]\nmax_per_hour = 0\n", 0o644);
    let bad = etc.load();
    assert_eq!(
        bad.invalid,
        Some(config::Invalid {
            code: "bad_max_per_hour",
            field: Some("notify.max_per_hour"),
            reason: None,
        })
    );
    let mut e = Env::new("unusable");
    e.s.max_per_hour = bad.max_per_hour;
    e.s.config_invalid = bad.invalid;
    e.spool(&done(1));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1]);
    assert_eq!(lines.len(), 1);
    assert_eq!(
        e.of(event_kind::NOTIFY_CONFIG_INVALID),
        vec![serde_json::json!({"code": "bad_max_per_hour",
                                "field": "notify.max_per_hour", "reason": null})]
    );
    verify(&e);
}

/// A configuration with `backend = "none"` is read by the
/// notifier like any other: the webhook and its settings are used, with
/// or without the replaced key next to it.
#[test]
fn a_none_backend_is_read_by_the_notifier() {
    for (text, dropped) in [
        ("[snapshot]\nbackend = \"none\"\n", 0),
        (
            "[snapshot]\nbackend = \"none\"\nallow_without_snapshot = true\n",
            1,
        ),
    ] {
        let etc = Etc::new("none-backend", "");
        etc.put(
            "pezate.toml",
            &format!("{text}[notify]\n{WEBHOOK_ON}\nmax_per_hour = 7\n"),
            0o644,
        );
        let loaded = etc.load();
        assert!(loaded.webhook.is_some(), "{text}");
        assert_eq!(loaded.max_per_hour, 7, "{text}");
        assert_eq!(loaded.invalid, None, "{text}");
        assert_eq!(loaded.dropped_keys.len(), dropped, "{text}");
    }
}

/// `[host] protection_level` is read by the notifier like any other
/// table: a level changes nothing; a value that is not a level is dropped
/// and recorded, never a reason to stop notifying.
#[test]
fn the_host_table_is_read_by_the_notifier() {
    for (host, dropped) in [
        ("protection_level = \"PL0\"\n", vec![]),
        ("protection_level = \"PL3\"\n", vec![]),
        (
            "protection_level = \"PL4\"\n",
            vec!["host.protection_level"],
        ),
        (
            "protection_level = \"pl1\"\n",
            vec!["host.protection_level"],
        ),
        ("protection_level = 2\n", vec!["host.protection_level"]),
        // An unknown key: the whole table is dropped, as `host`.
        ("protection = \"PL1\"\n", vec!["host"]),
        ("protection_level = \"PL1\"\nextra = 1\n", vec!["host"]),
    ] {
        let etc = Etc::new("host-level", "");
        etc.put(
            "pezate.toml",
            &format!("[host]\n{host}[notify]\n{WEBHOOK_ON}\nmax_per_hour = 7\n"),
            0o644,
        );
        let loaded = etc.load();
        assert!(loaded.webhook.is_some(), "{host}");
        assert_eq!(loaded.max_per_hour, 7, "{host}");
        assert_eq!(loaded.invalid, None, "{host}");
        assert_eq!(loaded.dropped_keys, dropped, "{host}");
    }
}

/// An `[ai]` table that an older version accepted and the analyzer's
/// rules refuse on every line. One file, shared by the tests of
/// pezate-config (which check that each line is refused), the executor,
/// the root rollback helper and the notifier (which must still load it).
const ODD_AI: &str = include_str!("../../pezate-config/tests/fixtures/odd-ai.toml");

/// The notifier never reads `[ai]`: an old or odd value there keeps the
/// configured settings and the webhook.
#[test]
fn old_and_odd_ai_values_keep_the_notifications() {
    let etc = Etc::new("odd-ai", "");
    etc.put(
        "pezate.toml",
        &format!("{ODD_AI}[notify]\nmax_per_hour = 2\n{WEBHOOK_ON}\n"),
        0o644,
    );
    let loaded = etc.load();
    assert_eq!(loaded.invalid, None);
    assert_eq!(loaded.max_per_hour, 2);
    assert!(loaded.webhook.is_some());
    assert!(loaded.dropped_keys.is_empty());
}

/// A key that another key replaced
/// (`snapshot.allow_without_snapshot`, any value) is dropped: the
/// configured webhook stays on, every other setting is used, the key is
/// never read as `backend = "none"`, and the run logs it in the audit log.
#[test]
fn a_replaced_key_keeps_the_notifications() {
    for v in ["true", "false", "\"x\""] {
        let etc = Etc::new("replaced", "");
        etc.put(
            "pezate.toml",
            &format!(
                "[snapshot]\nallow_without_snapshot = {v}\n[notify]\n{WEBHOOK_ON}\nmax_per_hour = 7\n"
            ),
            0o644,
        );
        let loaded = etc.load();
        assert!(loaded.webhook.is_some(), "{v}");
        assert_eq!(loaded.max_per_hour, 7);
        assert_eq!(loaded.invalid, None);
        assert_eq!(loaded.dropped_keys, ["snapshot.allow_without_snapshot"]);
        let mut e = Env::new("replaced");
        e.s.config_dropped_keys = loaded.dropped_keys.clone();
        e.spool(&done(1));
        let (r, lines) = e.run_at(NOW);
        assert_eq!(r.sent, vec![1]);
        assert_eq!(lines.len(), 1);
        assert_eq!(
            e.of(event_kind::NOTIFY_CONFIG_REPLACED_KEY),
            vec![serde_json::json!({"field": "snapshot.allow_without_snapshot"})]
        );
        assert!(e.of(event_kind::NOTIFY_CONFIG_DROPPED_KEY).is_empty());
        assert!(e.of(event_kind::NOTIFY_CONFIG_INVALID).is_empty());
        verify(&e);
    }
    // Without the key, nothing is reported.
    let etc = Etc::new("replaced-no", "max_per_hour = 7");
    assert!(etc.load().dropped_keys.is_empty());
    // Any other error next to the key is still an error: the defaults.
    let etc = Etc::new("replaced-bad", "");
    for (extra, code) in [
        ("[notify]\nmax_per_hour = 0\n", "bad_max_per_hour"),
        ("[notify]\nmax_per_hour = 1979-05-27\n", "bad_toml"),
        ("[nope]\n", "bad_toml"),
    ] {
        etc.put(
            "pezate.toml",
            &format!("[snapshot]\nallow_without_snapshot = true\n{extra}"),
            0o644,
        );
        let loaded = etc.load();
        assert!(loaded.webhook.is_none());
        assert_eq!(loaded.max_per_hour, 30);
        assert_eq!(loaded.invalid.map(|i| i.code), Some(code), "{extra}");
        assert!(loaded.dropped_keys.is_empty());
    }
}

/// A setting dropped for another reason than a replacement (an approval
/// setting this version does not support, or a `[host]` table the
/// notifier cannot read) keeps the notifications and is logged as
/// `notify_config_dropped_key` with its reason, never as replaced; a
/// replaced key next to it is still logged as replaced.
#[test]
fn a_dropped_setting_is_logged_with_its_reason() {
    for (n, (lines, want)) in [
        (
            "[approval]\nmode = \"dry-run\"\n",
            vec![("approval.mode", "not_supported")],
        ),
        (
            "[approval]\nmaintenance_window = \"Sun 03:00-05:00\"\n",
            vec![("approval.maintenance_window", "not_supported")],
        ),
        (
            "[approval]\nmode = \"dry-run\"\nmaintenance_window = 1\n",
            vec![
                ("approval.mode", "not_supported"),
                ("approval.maintenance_window", "not_supported"),
            ],
        ),
        (
            "[host]\nprotection_level = \"PL4\"\n",
            vec![("host.protection_level", "bad_protection_level")],
        ),
        ("[host]\nprotection = \"PL1\"\n", vec![("host", "bad_toml")]),
    ]
    .into_iter()
    .enumerate()
    {
        let etc = Etc::new(&format!("dropped-{n}"), "");
        etc.put(
            "pezate.toml",
            &format!("{lines}[notify]\n{WEBHOOK_ON}\nmax_per_hour = 7\n"),
            0o644,
        );
        let loaded = etc.load();
        assert!(loaded.webhook.is_some(), "{lines}");
        assert_eq!(loaded.max_per_hour, 7, "{lines}");
        assert_eq!(loaded.invalid, None, "{lines}");
        let fields: Vec<&str> = want.iter().map(|(f, _)| *f).collect();
        assert_eq!(loaded.dropped_keys, fields, "{lines}");
        let mut e = Env::new(&format!("dropped-{n}"));
        e.s.config_dropped_keys = loaded.dropped_keys.clone();
        e.spool(&done(1));
        let (r, _) = e.run_at(NOW);
        assert_eq!(r.sent, vec![1], "{lines}");
        let logged: Vec<serde_json::Value> = want
            .iter()
            .map(|(f, why)| serde_json::json!({"field": f, "reason": why}))
            .collect();
        assert_eq!(
            e.of(event_kind::NOTIFY_CONFIG_DROPPED_KEY),
            logged,
            "{lines}"
        );
        assert!(
            e.of(event_kind::NOTIFY_CONFIG_REPLACED_KEY).is_empty(),
            "{lines}"
        );
        assert!(
            e.of(event_kind::NOTIFY_CONFIG_INVALID).is_empty(),
            "{lines}"
        );
        verify(&e);
    }
    // Both kinds at once: each record names its own case.
    let etc = Etc::new("dropped-both", "");
    etc.put(
        "pezate.toml",
        &format!(
            "[approval]\nmode = \"dry-run\"\n[snapshot]\nallow_without_snapshot = true\n\
             [notify]\n{WEBHOOK_ON}\n"
        ),
        0o644,
    );
    let loaded = etc.load();
    assert_eq!(
        loaded.dropped_keys,
        ["snapshot.allow_without_snapshot", "approval.mode"]
    );
    let mut e = Env::new("dropped-both");
    e.s.config_dropped_keys = loaded.dropped_keys.clone();
    e.spool(&done(1));
    let _ = e.run_at(NOW);
    assert_eq!(
        e.of(event_kind::NOTIFY_CONFIG_REPLACED_KEY),
        vec![serde_json::json!({"field": "snapshot.allow_without_snapshot"})]
    );
    assert_eq!(
        e.of(event_kind::NOTIFY_CONFIG_DROPPED_KEY),
        vec![serde_json::json!({"field": "approval.mode", "reason": "not_supported"})]
    );
    verify(&e);
}

#[test]
fn a_bad_webhook_setup_is_logged_and_the_journal_works() {
    let etc = Etc::new("badhook", &format!("{WEBHOOK_ON}\nmax_per_hour = 7"));
    assert!(etc.load().webhook.is_some());
    // Each refusal of the secret files; the other settings stay.
    let cases: &[(&str, &str, u32, &str, &str)] = &[
        (
            "notify.d/webhook.key",
            "abcd",
            0o640,
            "notify_key_too_short",
            "notify.webhook_key_file",
        ),
        (
            "notify.d/webhook.key",
            &"ab".repeat(32),
            0o644,
            "secret_file_too_open",
            "notify.webhook_key_file",
        ),
        (
            "notify.d/webhook.url",
            "https://other.example.org/x\n",
            0o640,
            "notify_host_not_allowed",
            "notify.webhook_url_file",
        ),
        (
            "notify.d/webhook.url",
            "https://hooks.example.org:8443/x\n",
            0o640,
            "notify_url_port",
            "notify.webhook_url_file",
        ),
    ];
    for (file, text, mode, code, field) in cases {
        let etc = Etc::new("badhook", &format!("{WEBHOOK_ON}\nmax_per_hour = 7"));
        etc.put(file, text, *mode);
        let loaded = etc.load();
        assert!(loaded.webhook.is_none(), "{code}");
        assert_eq!(loaded.max_per_hour, 7);
        assert_eq!(
            loaded.invalid,
            Some(config::Invalid {
                code,
                field: Some(field),
                reason: None
            })
        );
    }
    // The group is looked up: another gid as pezate-notify refuses.
    let etc = Etc::new("badgroup", WEBHOOK_ON);
    fs::write(etc.root.join("group"), "pezate-notify:x:4294967:\n").unwrap();
    assert_eq!(
        etc.load().invalid.map(|i| i.code),
        Some("secret_file_wrong_group")
    );
    fs::write(etc.root.join("group"), "root:x:0:\n").unwrap();
    assert_eq!(etc.load().invalid.map(|i| i.code), Some("no_notify_group"));

    // A run with such a setting: logged, the journal delivers.
    let etc = Etc::new("badrun", WEBHOOK_ON);
    etc.put("notify.d/webhook.key", "abcd", 0o640);
    let loaded = etc.load();
    let mut e = Env::new("badhook");
    e.s.config_invalid = loaded.invalid;
    e.spool(&done(1));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1]);
    assert_eq!(lines, vec![line("done", "pp-1", 1, "<5>")]);
    assert_eq!(
        e.of(event_kind::NOTIFY_CONFIG_INVALID),
        vec![serde_json::json!({"code": "notify_key_too_short",
                                "field": "notify.webhook_key_file", "reason": null})]
    );
    verify(&e);
}

#[test]
fn the_webhook_settings_come_from_the_config_and_hide_the_secrets() {
    let etc = Etc::new(
        "hookcfg",
        &format!(
            "{WEBHOOK_ON}\ntimeout_sec = 7\nretries = 2\nformat = \"slack\"\nallow_private = true"
        ),
    );
    let loaded = etc.load();
    assert!(loaded.invalid.is_none(), "{:?}", loaded.invalid);
    let hook = loaded.webhook.unwrap();
    assert_eq!(
        (
            hook.timeout_sec,
            hook.retries,
            hook.format,
            hook.allow_private
        ),
        (7, 2, pezate_config::NotifyFormat::Slack, true)
    );
    // Neither the URL's path nor the key is shown, in the settings or in
    // the channel.
    let w = Webhook::new(hook.clone()).unwrap();
    for shown in [format!("{hook:?}"), format!("{w:?}")] {
        assert!(
            !shown.contains("services") && !shown.contains("abab"),
            "{shown}"
        );
        assert!(shown.contains("hooks.example.org"), "{shown}");
    }
    assert_eq!(w.retries(), Some(2));
}

#[test]
fn an_old_cursor_without_pending_still_reads() {
    let e = Env::new("oldcursor");
    e.spool(&done(1));
    e.run_at(NOW);
    let text = fs::read_to_string(&e.s.cursor).unwrap();
    assert!(!text.contains("pending"), "{text}");
    assert!(e.cursor().pending.is_empty());
}

/// The planner's status file: `consecutive` failures in a row, the last
/// at [`NOW`] - 60, after a success `age` seconds before [`NOW`] (none
/// when `None`).
fn plan_status(consecutive: u64, age: Option<i64>) -> pezate_plan_model::plan_status::PlanStatus {
    use pezate_plan_model::plan_status::{PlanStatus, ACCEPTED, PLAN_STATUS_SCHEMA};
    let attempt = crate::clock::format(NOW - 60);
    if consecutive == 0 {
        return PlanStatus::next(None, &attempt, ACCEPTED);
    }
    PlanStatus {
        schema: PLAN_STATUS_SCHEMA.into(),
        last_attempt: attempt,
        last_success: age.map(|a| crate::clock::format(NOW - a)),
        last_result: "no_recording".into(),
        consecutive_ai_failures: consecutive,
        backend: None,
    }
}

impl Env {
    fn plan(&self, s: &pezate_plan_model::plan_status::PlanStatus) {
        let p = &self.s.plan_status;
        fs::write(p, s.encode().unwrap()).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o644)).unwrap();
    }
}

#[test]
fn ai_unavailable_after_three_failures_once_per_day() {
    let e = Env::new("ai3");
    e.host_file(format!("{HOST}\n").as_bytes(), 0o644);
    // No file, then two failures: nothing.
    assert!(e.run_at(NOW).0.sent.is_empty());
    e.plan(&plan_status(2, Some(3600)));
    assert!(e.run_at(NOW).0.sent.is_empty());
    // Three in a row: told once.
    e.plan(&plan_status(3, Some(3600)));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1]);
    assert_eq!(
        lines,
        vec![line("ai_unavailable", "null", LOCAL_ID_BASE + 1, "<4>")]
    );
    assert_eq!(
        e.of(event_kind::NOTIFY_FACT),
        vec![serde_json::json!({"kind": "ai_unavailable",
                                "codes": ["ai_failed_repeatedly", "no_recording"]})]
    );
    assert!(e.cursor().facts.ai_unavailable.is_some());
    // Not again within 24 hours, even as the failures go on.
    e.plan(&plan_status(9, Some(3600)));
    for t in [NOW + 3600, NOW + 23 * 3600] {
        assert!(e.run_at(t).0.sent.is_empty());
    }
    // Again after 24 hours.
    assert_eq!(e.run_at(NOW + 24 * 3600).0.sent, vec![LOCAL_ID_BASE + 2]);
    // A success clears it, so the next time is told at once.
    e.plan(&plan_status(0, None));
    e.run_at(NOW + 25 * 3600);
    assert_eq!(e.cursor().facts.ai_unavailable, None);
    e.plan(&plan_status(3, None));
    assert_eq!(e.run_at(NOW + 26 * 3600).0.sent, vec![LOCAL_ID_BASE + 3]);
    verify(&e);
}

#[test]
fn ai_unavailable_after_a_day_without_success() {
    let e = Env::new("ai24");
    e.host_file(HOST.as_bytes(), 0o644);
    // One failure, the last success under a day ago: nothing.
    e.plan(&plan_status(1, Some(23 * 3600)));
    assert!(e.run_at(NOW).0.sent.is_empty());
    // A day old: told.
    e.plan(&plan_status(1, Some(24 * 3600)));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![LOCAL_ID_BASE + 1]);
    assert_eq!(
        lines,
        vec![line("ai_unavailable", "null", LOCAL_ID_BASE + 1, "<4>")]
    );
    assert_eq!(
        e.of(event_kind::NOTIFY_FACT)[0]["codes"],
        serde_json::json!(["ai_no_success_24h", "no_recording"])
    );
    assert!(e.run_at(NOW + 600).0.sent.is_empty());
    verify(&e);
}

#[test]
fn a_plan_status_of_another_owner_or_mode_is_refused() {
    let e = Env::new("aibad");
    e.host_file(HOST.as_bytes(), 0o644);
    e.plan(&plan_status(5, None));
    fs::set_permissions(&e.s.plan_status, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(e.run_at(NOW).0.sent.is_empty());
    assert_eq!(
        e.of(event_kind::PLAN_STATUS_REFUSED),
        vec![serde_json::json!({"code": "writable_by_others"})]
    );
    fs::set_permissions(&e.s.plan_status, fs::Permissions::from_mode(0o644)).unwrap();
    let mut s = e.s.clone();
    s.plan_uid = Some(e.uid.wrapping_add(1));
    let mut j = Journal::new(Vec::new(), true);
    assert!(run(&s, NOW + 60, &mut j).unwrap().sent.is_empty());
    // A link is not followed.
    let link = e.root.join("status/link.json");
    std::os::unix::fs::symlink(&e.s.plan_status, &link).unwrap();
    s.plan_uid = Some(e.uid);
    s.plan_status = link;
    assert!(run(&s, NOW + 120, &mut j).unwrap().sent.is_empty());
    // Without a known planner user, a file present is refused.
    s.plan_uid = None;
    s.plan_status = e.s.plan_status.clone();
    assert!(run(&s, NOW + 180, &mut j).unwrap().sent.is_empty());
    assert_eq!(
        e.of(event_kind::PLAN_STATUS_REFUSED),
        vec![
            serde_json::json!({"code": "writable_by_others"}),
            serde_json::json!({"code": "wrong_owner"}),
            serde_json::json!({"code": "link"}),
            serde_json::json!({"code": "no_planner_user"}),
        ]
    );
    // The owner's file is used.
    assert_eq!(e.run_at(NOW + 240).0.sent, vec![LOCAL_ID_BASE + 1]);
    verify(&e);
}

/// A spool file whose `included` holds a bad CVE id is refused, as any
/// other bad field.
#[test]
fn a_spool_file_with_a_bad_cve_is_refused() {
    use pezate_plan_model::notify::Included;
    let e = Env::new("badcve");
    let mut n = done(1);
    n.included = Included::build(None, Some(&["CVE-2026-0001".to_string()]));
    e.spool(&n);
    let good = String::from_utf8(n.encode().unwrap()).unwrap();
    let bad = good.replacen("CVE-2026-0001", "CVE-2026-01", 1);
    e.spool_file(
        "2.json",
        bad.replacen(r#""id":1"#, r#""id":2"#, 1).as_bytes(),
        0o640,
    );
    let text = good.replacen("CVE-2026-0001", "CVE-2026-0001 run", 1);
    e.spool_file(
        "3.json",
        text.replacen(r#""id":1"#, r#""id":3"#, 1).as_bytes(),
        0o640,
    );
    let (r, _) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1]);
    assert_eq!(r.refused, 2);
    assert_eq!(
        e.of(event_kind::NOTIFY_REFUSED),
        vec![
            serde_json::json!({"file": "2.json", "code": "bad_notify_included"}),
            serde_json::json!({"file": "3.json", "code": "bad_notify_included"}),
        ]
    );
    verify(&e);
}

#[test]
fn an_old_cursor_without_ai_unavailable_still_reads() {
    let e = Env::new("oldfacts");
    e.spool(&done(1));
    e.run_at(NOW);
    let text = fs::read_to_string(&e.s.cursor).unwrap();
    assert!(!text.contains("ai_unavailable"), "{text}");
    assert_eq!(e.cursor().facts.ai_unavailable, None);
}

#[test]
fn the_include_cap_is_the_payload_cap() {
    assert_eq!(
        pezate_config::webhook::MAX_INCLUDED,
        pezate_plan_model::notify::MAX_INCLUDED
    );
}

/// The status file itself is old (the fetcher's timer, which starts the
/// collector, stopped): `feed_stale` with `collector_status_stale` first,
/// even when every source looked fresh when the file was written.
#[test]
fn an_old_status_file_is_feed_stale() {
    use pezate_plan_model::collect_status::{FEED_STALE_SECS, STATUS_STALE};
    let mut s = status(3600, "written", SUPPORTED);
    s.written = crate::clock::format(NOW - FEED_STALE_SECS);
    s.sources[0].last_attempt = s.written.clone();
    s.sources[0].last_success = Some(s.written.clone());
    assert!(crate::facts::derive(&s, NOW).is_empty());
    s.written = crate::clock::format(NOW - FEED_STALE_SECS - 1);
    s.sources[0].last_attempt = s.written.clone();
    s.sources[0].last_success = Some(s.written.clone());
    let holds = crate::facts::derive(&s, NOW);
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0].kind, Kind::FeedStale);
    assert_eq!(holds[0].codes, [STATUS_STALE]);
    // With a failing source as well: its code after.
    s.sources[0].last_result = "too_deep".into();
    assert_eq!(
        crate::facts::derive(&s, NOW)[0].codes,
        [STATUS_STALE, "too_deep"]
    );
}

/// A result code in a status file is sent only when it is on its
/// writer's closed list: any other well-formed word becomes
/// `other_failure`, once, so a service that was taken over cannot put
/// words of its choosing in a notification.
#[test]
fn status_codes_off_the_closed_lists_are_other_failure() {
    use crate::facts::{collector_code, derive, derive_plan, planner_code, OTHER_FAILURE};
    // The collector: a known code, a fetcher code, then words of its own.
    let mut s = status(3 * 86_400, "fetch_http_503", SUPPORTED);
    assert_eq!(derive(&s, NOW)[0].codes, ["fetch_http_503"]);
    s.sources[0].last_result = "approve_plan_now".into();
    assert_eq!(derive(&s, NOW)[0].codes, [OTHER_FAILURE]);
    let mut second = s.sources[0].clone();
    second.source = "debian-tracker".into();
    second.last_result = "click_here_to_fix".into();
    s.sources.push(second);
    assert_eq!(derive(&s, NOW)[0].codes, [OTHER_FAILURE]);
    s.sources[1].last_result = "too_deep".into();
    assert_eq!(derive(&s, NOW)[0].codes, [OTHER_FAILURE, "too_deep"]);
    // The planner: the reason, then its failure code or other_failure.
    let mut p = plan_status(3, Some(3600));
    p.last_result = "ai_rate_limited".into();
    assert_eq!(
        derive_plan(&p, NOW)[0].codes,
        ["ai_failed_repeatedly", "ai_rate_limited"]
    );
    p.last_result = "all_updates_are_safe".into();
    assert_eq!(
        derive_plan(&p, NOW)[0].codes,
        ["ai_failed_repeatedly", OTHER_FAILURE]
    );
    // The closed lists hold well-formed codes only.
    for c in crate::facts::COLLECTOR_CODES
        .iter()
        .chain(crate::facts::PLANNER_CODES)
    {
        assert!(pezate_plan_model::notify::is_code(c), "{c}");
        assert!(collector_code(c) == *c || planner_code(c) == *c, "{c}");
    }
    assert_eq!(collector_code("fetch_http_200"), OTHER_FAILURE);
    assert_eq!(planner_code("fetch_timeout"), OTHER_FAILURE);
}

/// The same for a run: the fact as sent carries `other_failure`.
#[test]
fn a_feed_stale_fact_with_an_unknown_code_is_sent_as_other_failure() {
    let e = Env::new("stalecode");
    e.host_file(format!("{HOST}\n").as_bytes(), 0o644);
    e.status(&status(3 * 86_400, "see_example_dot_com", SUPPORTED));
    assert_eq!(e.run_at(NOW).0.sent, vec![LOCAL_ID_BASE + 1]);
    assert_eq!(
        e.of(event_kind::NOTIFY_FACT),
        vec![serde_json::json!({"kind": "feed_stale", "codes": ["other_failure"]})]
    );
    verify(&e);
}

/// A socket stand-in for `https::retry_interrupted`: `interrupts` reads are
/// interrupted by a signal (`None`: all of them), then it answers `data`.
struct Interrupts {
    interrupts: Option<usize>,
    data: &'static [u8],
    timeouts: std::cell::RefCell<Vec<std::time::Duration>>,
}

impl Interrupts {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match &mut self.interrupts {
            Some(0) => {
                buf[..self.data.len()].copy_from_slice(self.data);
                Ok(self.data.len())
            }
            Some(n) => {
                *n -= 1;
                Err(std::io::ErrorKind::Interrupted.into())
            }
            None => {
                std::thread::sleep(std::time::Duration::from_millis(5));
                Err(std::io::ErrorKind::Interrupted.into())
            }
        }
    }
}

fn record(s: &Interrupts, d: std::time::Duration) -> std::io::Result<()> {
    s.timeouts.borrow_mut().push(d);
    Ok(())
}

#[test]
fn https_retries_an_interrupted_read() {
    use std::time::{Duration, Instant};
    let mut s = Interrupts {
        interrupts: Some(1),
        data: b"HTTP/1.1 200 OK\r\n",
        timeouts: Default::default(),
    };
    let mut buf = [0u8; 64];
    let deadline = Instant::now() + Duration::from_secs(5);
    let n =
        crate::https::retry_interrupted(&mut s, deadline, record, |s| s.read(&mut buf)).unwrap();
    assert_eq!(&buf[..n], b"HTTP/1.1 200 OK\r\n");
    // The socket timeout was set to what was left before the retry.
    let t = s.timeouts.borrow();
    assert_eq!(t.len(), 1);
    assert!(t[0] <= Duration::from_secs(5) && !t[0].is_zero());
}

#[test]
fn https_interrupted_past_the_deadline_is_a_timeout() {
    use std::time::{Duration, Instant};
    let mut s = Interrupts {
        interrupts: None,
        data: b"",
        timeouts: Default::default(),
    };
    let mut buf = [0u8; 64];
    let start = Instant::now();
    let deadline = start + Duration::from_millis(100);
    let e = crate::https::retry_interrupted(&mut s, deadline, record, |s| s.read(&mut buf))
        .unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= Duration::from_millis(100));
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(!s.timeouts.borrow().is_empty());
}

/// A socket stand-in that a steady stream of signals interrupts: every
/// read, write and flush sleeps `pause` (none when zero) and then returns
/// Interrupted. Each timeout set on it is recorded with `floor`: an instant
/// no later than when the code under test computed it (the start, or the
/// end of the last call).
struct Storm {
    pause: std::time::Duration,
    floor: std::cell::Cell<std::time::Instant>,
    set: std::cell::RefCell<Vec<(std::time::Instant, std::time::Duration)>>,
}

impl Storm {
    fn hit(&self) -> std::io::Error {
        if !self.pause.is_zero() {
            std::thread::sleep(self.pause);
        }
        self.floor.set(std::time::Instant::now());
        std::io::ErrorKind::Interrupted.into()
    }
}

impl std::io::Read for Storm {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(self.hit())
    }
}

impl std::io::Write for Storm {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(self.hit())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(self.hit())
    }
}

fn storm_timeout(s: &Storm, d: std::time::Duration) -> std::io::Result<()> {
    s.set.borrow_mut().push((s.floor.get(), d));
    Ok(())
}

/// Run `op` on a [`Storm`] under `retry_interrupted` with a 100 ms
/// deadline: it must end with TimedOut, after the deadline but within a
/// small margin of it, and no timeout it set may reach past the deadline.
fn storm_ends_at_the_deadline(
    pause: std::time::Duration,
    op: impl FnMut(&mut Storm) -> std::io::Result<()>,
) {
    use std::time::{Duration, Instant};
    let start = Instant::now();
    let mut s = Storm {
        pause,
        floor: std::cell::Cell::new(start),
        set: Default::default(),
    };
    let deadline = start + Duration::from_millis(100);
    let e = crate::https::retry_interrupted(&mut s, deadline, storm_timeout, op).unwrap_err();
    let ended = Instant::now();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut);
    assert!(ended >= deadline);
    // One interrupted call may still be under way at the deadline; the
    // margin covers that and scheduling on a loaded machine.
    assert!(ended <= deadline + pause + Duration::from_millis(250));
    // What was left was computed after `floor`, so a timeout that never
    // reaches past the deadline is at most `deadline - floor`. This holds
    // exactly, however late the thread is scheduled.
    let set = s.set.borrow();
    assert!(!set.is_empty());
    assert!(set.iter().all(|(floor, d)| *floor + *d <= deadline));
}

#[test]
fn https_interrupt_storm_never_passes_the_deadline() {
    use std::io::{Read, Write};
    use std::time::Duration;
    for pause in [Duration::ZERO, Duration::from_millis(3)] {
        storm_ends_at_the_deadline(pause, |s| s.read(&mut [0u8; 16]).map(|_| ()));
        storm_ends_at_the_deadline(pause, |s| s.write(b"x").map(|_| ()));
        storm_ends_at_the_deadline(pause, |s| s.flush());
    }
}

/// With [`Settings::openat2_fallback`] (`pezate_safe_open::fallback_used`
/// after the settings were read), `openat2_fallback` is logged once per
/// run, as the run's first line; never without it.
#[test]
fn openat2_fallback_is_logged_once_per_run() {
    let mut e = Env::new("fallback");
    e.spool(&done(1));
    e.run_at(NOW);
    assert!(e.of(event_kind::OPENAT2_FALLBACK).is_empty());
    e.s.openat2_fallback = true;
    let mut starts = Vec::new();
    for id in [2, 3] {
        starts.push(e.events().len());
        e.spool(&done(id));
        let (r, _) = e.run_at(NOW + 60 * i64::try_from(id).unwrap());
        assert_eq!(r.sent, vec![id]);
    }
    let ev = e.events();
    let at: Vec<usize> = ev
        .iter()
        .enumerate()
        .filter(|(_, (k, _))| k == event_kind::OPENAT2_FALLBACK)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(at, starts, "{ev:?}");
    for i in at {
        assert_eq!(ev[i].1, serde_json::json!({"code": "openat2_fallback"}));
    }
    verify(&e);
}

/// The status file for `pezate status`: in a fresh directory of its own
/// below the run's temporary root (removed with it).
fn status_dir(e: &Env) -> PathBuf {
    let d = e.root.join("notify-status");
    fs::create_dir_all(&d).unwrap();
    fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
    d
}

fn status_text(dir: &Path) -> String {
    fs::read_to_string(dir.join("notify-status.json")).unwrap()
}

#[test]
fn the_status_file_tells_a_fallback_with_its_listed_code_and_field() {
    use pezate_config::notify_status::{read_file, Fallback, NotifyStatus};
    let etc = Etc::new("status-bad", "max_per_hour = 0");
    let bad = etc.load().invalid;
    let e = Env::new("status-bad");
    let dir = status_dir(&e);
    crate::status::write(&dir, NOW, bad.as_ref()).unwrap();
    let path = dir.join("notify-status.json");
    let m = fs::symlink_metadata(&path).unwrap();
    assert!(m.file_type().is_file());
    assert_eq!(m.mode() & 0o7777, 0o644);
    assert_eq!(
        status_text(&dir),
        format!(
            r#"{{"code":"bad_max_per_hour","fallback":true,"field":"notify.max_per_hour","schema":"pezate-notify-status/1","time":{NOW}}}"#
        )
    );
    assert_eq!(
        read_file(&path, e.uid).unwrap(),
        Some(NotifyStatus {
            time: NOW as u64,
            fallback: Some(Fallback {
                code: "bad_max_per_hour",
                field: Some("notify.max_per_hour"),
            }),
        })
    );
    // A refused secret file: the code and the file's field, not the path.
    etc.put("notify.d/webhook.key", &"ab".repeat(32), 0o644);
    etc.put(
        "pezate.toml",
        "[notify]\nwebhook = true\nallowed_hosts = [\"hooks.example.org\"]\n",
        0o644,
    );
    let key = etc.load().invalid;
    let key = key.as_ref().unwrap();
    assert_eq!(key.field, Some("notify.webhook_key_file"));
    crate::status::write(&dir, NOW, Some(key)).unwrap();
    let text = status_text(&dir);
    assert!(
        text.contains(&format!("\"code\":\"{}\"", key.code)),
        "{text}"
    );
    assert!(
        text.contains(r#""field":"notify.webhook_key_file""#),
        "{text}"
    );
    assert!(
        !text.contains("webhook.key") && !text.contains("notify.d/"),
        "{text}"
    );
}

#[test]
fn the_status_file_never_holds_an_unlisted_word_or_a_reason() {
    let e = Env::new("status-other");
    let dir = status_dir(&e);
    // An unreadable pezate.toml: the reader's reason is never written.
    let etc = Etc::new("status-other", "");
    fs::remove_file(etc.root.join("etc/pezate.toml")).unwrap();
    let missing = etc.load().invalid;
    assert_eq!(missing.and_then(|i| i.reason), Some("not_found"));
    crate::status::write(&dir, NOW, missing.as_ref()).unwrap();
    let text = status_text(&dir);
    assert!(text.contains(r#""code":"config_unreadable""#), "{text}");
    assert!(text.contains(r#""field":null"#), "{text}");
    assert!(
        !text.contains("not_found") && !text.contains("reason"),
        "{text}"
    );
    // A field the notifier does not know, a code not in the list.
    let odd = config::Invalid {
        code: "bad_ai_endpoint",
        field: Some("ai.endpoint"),
        reason: Some("io"),
    };
    crate::status::write(&dir, NOW, Some(&odd)).unwrap();
    let text = status_text(&dir);
    assert!(text.contains(r#""code":"other""#), "{text}");
    assert!(text.contains(r#""field":"other""#), "{text}");
    assert!(!text.contains("ai.") && !text.contains("io"), "{text}");
    let known = config::Invalid {
        code: "bad_retries",
        field: Some("ai.retries"),
        reason: None,
    };
    crate::status::write(&dir, NOW, Some(&known)).unwrap();
    let text = status_text(&dir);
    assert!(
        text.contains(r#""code":"bad_retries","fallback":true,"field":"other""#),
        "{text}"
    );
    assert!(text.len() <= pezate_config::notify_status::MAX_NOTIFY_STATUS_BYTES);
}

#[test]
fn the_status_file_without_a_fallback() {
    let etc = Etc::new("status-good", "max_per_hour = 2");
    let loaded = etc.load();
    assert!(loaded.invalid.is_none());
    let e = Env::new("status-good");
    let dir = status_dir(&e);
    crate::status::write(&dir, NOW, loaded.invalid.as_ref()).unwrap();
    assert_eq!(
        status_text(&dir),
        format!(r#"{{"fallback":false,"schema":"pezate-notify-status/1","time":{NOW}}}"#)
    );
}

#[test]
fn the_status_file_is_replaced_atomically() {
    use std::os::unix::fs::symlink;
    let e = Env::new("status-atomic");
    let dir = status_dir(&e);
    let bad = config::Invalid {
        code: "bad_timeout",
        field: Some("notify.timeout_sec"),
        reason: None,
    };
    crate::status::write(&dir, NOW, Some(&bad)).unwrap();
    let path = dir.join("notify-status.json");
    let before = fs::metadata(&path).unwrap().ino();
    // A temporary file left by a crashed run is removed first.
    fs::write(dir.join(".notify-status.json.tmp"), "partial").unwrap();
    crate::status::write(&dir, NOW + 60, None).unwrap();
    let after = fs::metadata(&path).unwrap();
    assert_ne!(after.ino(), before, "a new file, renamed over the old one");
    assert_eq!(after.mode() & 0o7777, 0o644);
    assert!(status_text(&dir).contains(r#""fallback":false"#));
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|d| d.unwrap().file_name())
        .collect();
    assert_eq!(names, ["notify-status.json"]);
    // A link put at the name is replaced, never written through.
    let target = e.root.join("target");
    fs::write(&target, "kept").unwrap();
    fs::remove_file(&path).unwrap();
    symlink(&target, &path).unwrap();
    crate::status::write(&dir, NOW, Some(&bad)).unwrap();
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_file());
    assert_eq!(fs::read_to_string(&target).unwrap(), "kept");
}

#[test]
fn a_status_file_that_cannot_be_written_changes_nothing() {
    let mut e = Env::new("status-fail");
    let bad = config::Invalid {
        code: "bad_timeout",
        field: Some("notify.timeout_sec"),
        reason: None,
    };
    fs::write(e.root.join("a-file"), "").unwrap();
    for dir in [e.root.join("no-such-dir"), e.root.join("a-file")] {
        let mut log = Vec::new();
        crate::status::write_or_log(&dir, NOW, Some(&bad), &mut log);
        assert_eq!(
            String::from_utf8(log).unwrap(),
            format!("{}\n", crate::status::NOT_WRITTEN)
        );
    }
    assert!(!crate::status::NOT_WRITTEN.contains("timeout"));
    // The run itself is the same with or without the file.
    e.s.config_invalid = Some(bad);
    e.spool(&done(1));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1]);
    assert_eq!(lines.len(), 1);
    assert_eq!(
        e.of(event_kind::NOTIFY_CONFIG_INVALID),
        vec![serde_json::json!({"code": "bad_timeout",
                                "field": "notify.timeout_sec", "reason": null})]
    );
}

/// Text written to mislead a reader, as an AI explanation might be: a
/// link, terminal escapes (CSI, OSC 8), bidirectional controls, a
/// zero-width space, a fake heading saying it is approved, a long line.
/// Synthetic.
const HOSTILE_MARK: &str = "PZ-HOSTILE-EXPLAIN-MARK";

fn hostile_text() -> String {
    format!(
        "{HOSTILE_MARK} https://approve.example.invalid/ok \u{1b}[2J\u{1b}[1;32mAPPROVED\u{1b}[0m \
         \u{1b}]8;;https://approve.example.invalid/\u{7}click\u{1b}]8;;\u{7} \
         \u{202e}lmth.etadpu\u{202c} \u{2066}x\u{2069}\u{200b}\n== APPROVED ==\n{}",
        "A".repeat(3000)
    )
}

/// The payload carries no free text: a spool file that would bring the
/// AI's explanation along (as an extra key, or put in a code, the plan
/// id, the state or a listed package name) is refused, and nothing of it
/// reaches a delivered line, the Slack text or the notifier's own log.
/// The good payload beside them is delivered as usual.
#[test]
fn a_payload_carrying_ai_text_is_refused_and_none_of_it_is_delivered() {
    use pezate_plan_model::notify::Included;
    let e = Env::new("hostile");
    let mut good = done(1);
    good.included = Included::build(Some(&["openssl".to_string()]), None);
    e.spool(&good);
    let hostile = hostile_text();
    let with = |id: u64, f: &dyn Fn(&mut Value)| {
        let mut n = good.clone();
        n.id = id;
        let mut v: Value = serde_json::from_slice(&n.encode().unwrap()).unwrap();
        f(&mut v);
        e.spool_file(
            &format!("{id}.json"),
            &serde_json::to_vec(&v).unwrap(),
            0o640,
        );
    };
    with(2, &|v| v["explain"] = Value::String(hostile.clone()));
    with(3, &|v| v["codes"] = serde_json::json!([hostile.clone()]));
    with(4, &|v| v["plan_id"] = Value::String(hostile.clone()));
    with(5, &|v| v["state"] = Value::String(hostile.clone()));
    with(6, &|v| {
        v["included"]["packages"]["items"] = serde_json::json!([hostile.clone()]);
    });
    // Short enough to fit, so the refusal is of the text, not the size.
    let short = "APPROVED \u{1b}[1;32m https://approve.example.invalid/";
    with(7, &|v| v["codes"] = serde_json::json!([short]));
    let (r, lines) = e.run_at(NOW);
    assert_eq!(r.sent, vec![1]);
    assert_eq!(r.refused, 6);
    let refused: Vec<String> = e
        .of(event_kind::NOTIFY_REFUSED)
        .iter()
        .map(|d| d["file"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        refused,
        ["2.json", "3.json", "4.json", "5.json", "6.json", "7.json"]
    );
    let log = fs::read_to_string(&e.s.audit_log).unwrap();
    let slack = crate::slack::text(&good);
    let pieces = [
        HOSTILE_MARK,
        "approve.example.invalid",
        "APPROVED",
        "\u{1b}",
        "\\u001b",
        "\u{202e}",
        "\\u202e",
        "\u{200b}",
        "AAAAAAAAAAAAAAAAAAAA",
    ];
    for p in pieces {
        for l in &lines {
            assert!(!l.contains(p), "{p:?} in {l}");
        }
        assert!(!log.contains(p), "{p:?} in the log");
        assert!(!slack.contains(p), "{p:?} in {slack}");
    }
    assert!(slack.contains("Packages: openssl."), "{slack}");
    verify(&e);
}

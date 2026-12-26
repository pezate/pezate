// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The checks against a fake machine. Every value here is synthetic.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;

use pezate_approval::record::{self, AuditSeen, RestoreBackend};
use pezate_approval::Signer;
use pezate_config::Config;
use pezate_exec_host::snapper::RawSnapshot;
use pezate_ipc::ScriptBundle;
use pezate_plan_model::trial::{Trial, TrialDir, TrialEntry, TrialKind, TrialStep, TRIAL_SCHEMA};
use pezate_plan_model::{self as plan, Procedure, ScriptStep, Step, LEVEL_B_CANON_VERSION, SCHEMA};
use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};

use crate::checks::{units_ok, UnitRef};
use crate::codes::*;
use crate::host::*;
use crate::instance;
use crate::store::{self, Arm, StepResult};

const PLAN: &str = "pp-test-1";
const ID: &str = "0123456789abcdef0123456789abcdef";
const HOST_ID: &str = "00000000000000000000000000000001";
const EXEC: u32 = 990;
const ROOT_DEV: u64 = 26;
const NOW: &str = "2026-11-27T01:00:00Z";
const ROOT_LINE: &str = "29 1 0:26 /@ / rw,relatime shared:1 - btrfs /dev/vda2 rw,relatime,ssd,subvolid=256,subvol=/@\n";
const CANON: &str = "#!/bin/bash\n# pezate level-b-canon/1\nset -euo pipefail\ntrue\n";
const TARGET: &str = "/srv/app/conf/a.conf";

fn h(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn key(seed: u8) -> PrivateKey {
    PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32]))
}

fn sign(k: &PrivateKey, msg: &[u8]) -> Vec<u8> {
    k.sign(pezate_approval::NAMESPACE, HashAlg::Sha512, msg)
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap()
        .into_bytes()
}

fn signer(k: &PrivateKey, name: &str) -> Signer {
    Signer::parse(name, &k.public_key().to_openssh().unwrap()).unwrap()
}

fn entry(path: &str, kind: TrialKind) -> TrialEntry {
    let file = kind == TrialKind::File;
    TrialEntry {
        path: path.into(),
        kind,
        sha256: file.then(|| h('c')),
        target: None,
        mode: if file { 0o644 } else { 0 },
        uid: 0,
        gid: 0,
        nlink: u64::from(file),
        acl: false,
        xattr: false,
        varies: false,
    }
}

fn trial_step(path: &str) -> TrialStep {
    let (dir, name) = path.rsplit_once('/').unwrap();
    TrialStep {
        index: 1,
        written: vec![entry(path, TrialKind::File)],
        before: vec![entry(path, TrialKind::Absent)],
        rw_dirs: vec![TrialDir {
            path: dir.into(),
            before: vec![],
            after: vec![name.into()],
        }],
        opened: vec![],
        bash_sha256: h('b'),
        bash_version: "5.2.21".into(),
    }
}

fn dir_facts(mode: u32) -> Facts {
    Facts {
        kind: Kind::Dir,
        mode,
        uid: 0,
        gid: 0,
        nlink: 2,
        dev: ROOT_DEV,
        sha256: None,
        target: None,
        acl: false,
        xattr: false,
    }
}

/// The signed inputs of one plan, by file name.
fn signed(item: TrialStep, k1: &PrivateKey, k2: &PrivateKey) -> BTreeMap<&'static str, Vec<u8>> {
    let bundle = ScriptBundle {
        step: 1,
        canon: CANON.into(),
        data: vec![],
        human: "true\n".into(),
    };
    let proc = Procedure {
        schema: SCHEMA.into(),
        plan_id: PLAN.into(),
        host_id: HOST_ID.into(),
        created_at: "2026-11-27T00:00:00Z".into(),
        expires_at: "2026-11-28T00:00:00Z".into(),
        inventory_hash: h('a'),
        steps: vec![
            Step::Snapshot {},
            Step::LevelB(ScriptStep {
                canon_version: LEVEL_B_CANON_VERSION.into(),
                canon_sha256: plan::hash_bytes(CANON.as_bytes()),
                canon_bytes: CANON.len() as u64,
                human_sha256: plan::hash_bytes(b"true\n"),
                human_bytes: 5,
                data: vec![],
            }),
        ],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    let trial = Trial {
        schema: TRIAL_SCHEMA.into(),
        plan_id: PLAN.into(),
        plan_hash: plan::hash(&proc).unwrap(),
        steps: vec![item],
    };
    let t_raw = pezate_plan_model::trial::to_bytes(&trial).unwrap();
    let audit = AuditSeen {
        outcome: "reviewed",
        reason: None,
    };
    let s1 = record::stage1_with_trial(
        &proc,
        ID,
        None,
        &[1],
        audit,
        RestoreBackend::Snapper,
        Some(&t_raw),
    )
    .unwrap();
    let s1_raw = record::to_bytes(&s1).unwrap();
    let s2_raw = record::to_bytes(&record::stage2(&s1).unwrap()).unwrap();
    let mut inputs = BTreeMap::new();
    inputs.insert("procedure.json", plan::canonical(&proc).unwrap());
    inputs.insert("stage1.sig", sign(k1, &s1_raw));
    inputs.insert("stage1.json", s1_raw);
    inputs.insert("stage2.sig", sign(k2, &s2_raw));
    inputs.insert("stage2.json", s2_raw);
    inputs.insert("trial.json", t_raw);
    inputs.insert(
        "scripts.json",
        pezate_ipc::encode_scripts(&[bundle]).unwrap(),
    );
    inputs
}

/// A machine where every check passes.
struct Fake {
    log: RefCell<Vec<&'static str>>,
    uid: u32,
    pid: u32,
    pids: Vec<u32>,
    placement: Result<(), &'static str>,
    mountinfo: String,
    facts: BTreeMap<String, Facts>,
    names: BTreeMap<String, Vec<String>>,
    lock: Lock,
    tombstone: Result<bool, &'static str>,
    config: String,
    host_id: String,
    host_id_err: Option<&'static str>,
    signers: Vec<Signer>,
    inputs: BTreeMap<&'static str, Vec<u8>>,
    now: i64,
    snapshots: Vec<RawSnapshot>,
    free: u64,
    store: BTreeMap<String, Vec<u8>>,
    write_fails: bool,
    units: BTreeMap<String, UnitFacts>,
}

fn snapshot(n: u32, uid: u32, date: i64) -> RawSnapshot {
    let mut ud = BTreeMap::new();
    ud.insert("pezate_plan_id".to_string(), PLAN.to_string());
    (
        n,
        0,
        0,
        date,
        uid,
        format!("pezate:{PLAN}"),
        String::new(),
        ud,
    )
}

impl Fake {
    fn new() -> Fake {
        Fake::with(trial_step(TARGET))
    }

    fn with(item: TrialStep) -> Fake {
        let k = key(1);
        let now = pezate_ipc::utc::parse(NOW).unwrap();
        let mut facts = BTreeMap::new();
        for d in ["/", "/srv", "/srv/app", "/srv/app/conf", "/usr", "/usr/bin"] {
            facts.insert(d.to_string(), dir_facts(0o755));
        }
        facts.insert(crate::INNER_DIR.to_string(), dir_facts(0o700));
        facts.insert(
            "/usr/bin/bash".to_string(),
            Facts {
                kind: Kind::File,
                mode: 0o755,
                nlink: 1,
                sha256: Some(h('b')),
                ..dir_facts(0)
            },
        );
        let mut names = BTreeMap::new();
        names.insert("/srv/app/conf".to_string(), vec![]);
        Fake {
            log: RefCell::new(Vec::new()),
            uid: 0,
            pid: 1,
            pids: vec![1],
            placement: Ok(()),
            mountinfo: ROOT_LINE.to_string(),
            facts,
            names,
            lock: Lock::Held,
            tombstone: Ok(false),
            config: String::new(),
            host_id: HOST_ID.to_string(),
            host_id_err: None,
            signers: vec![signer(&k, "a.pub")],
            inputs: signed(item, &k, &k),
            now,
            snapshots: vec![snapshot(5, EXEC, now - 60), snapshot(4, 0, now - 30)],
            free: 8 << 30,
            store: BTreeMap::new(),
            write_fails: false,
            units: BTreeMap::new(),
        }
    }

    fn note(&self, what: &'static str) {
        self.log.borrow_mut().push(what);
    }

    fn key(f: StoreFile<'_>) -> String {
        match f {
            StoreFile::Result { plan_id, step } => format!("result/{plan_id}/{step}"),
            StoreFile::Outer { approval_id } => format!("outer/{approval_id}"),
            StoreFile::Inner { approval_id } => format!("inner/{approval_id}"),
        }
    }

    fn result(&self) -> Option<StepResult> {
        let b = self.store.get(&format!("result/{PLAN}/1"))?;
        StepResult::parse(b, PLAN, 1)
    }

    fn set_result(&mut self, r: &StepResult) {
        self.store
            .insert(format!("result/{PLAN}/1"), r.to_bytes().unwrap());
    }
}

impl Host for Fake {
    fn uid(&self) -> Option<u32> {
        self.note("uid");
        Some(self.uid)
    }
    fn pid(&self) -> u32 {
        self.note("pid");
        self.pid
    }
    fn proc_pids(&self) -> Option<Vec<u32>> {
        self.note("proc_pids");
        Some(self.pids.clone())
    }
    fn store_placement(&self) -> Result<(), &'static str> {
        self.note("store_placement");
        self.placement
    }
    fn mountinfo(&self) -> Option<Vec<u8>> {
        self.note("mountinfo");
        Some(self.mountinfo.clone().into_bytes())
    }
    fn facts(&self, path: &str) -> Result<Facts, Failed> {
        self.note("facts");
        Ok(self.facts.get(path).cloned().unwrap_or_else(Facts::absent))
    }
    fn dir_names(&self, path: &str, max: usize) -> Result<Vec<String>, Failed> {
        self.note("dir_names");
        let n = self.names.get(path).cloned().ok_or(Failed)?;
        if n.len() > max {
            return Err(Failed);
        }
        Ok(n)
    }
    fn lock(&mut self) -> Lock {
        self.note("lock");
        self.lock
    }
    fn tombstone(&self, _plan_id: &str) -> Result<bool, &'static str> {
        self.note("tombstone");
        self.tombstone
    }
    fn config(&self) -> Result<Config, &'static str> {
        self.note("config");
        pezate_config::parse(self.config.as_bytes()).map_err(|e| e.code)
    }
    fn accounts(&self) -> Result<Accounts, &'static str> {
        self.note("accounts");
        Ok(Accounts {
            exec_uid: EXEC,
            exec_gid: EXEC,
        })
    }
    fn host_id(&self) -> Result<String, &'static str> {
        self.note("host_id");
        self.host_id_err
            .map_or_else(|| Ok(self.host_id.clone()), Err)
    }
    fn signers(&self, _dir: &str) -> Result<Vec<Signer>, &'static str> {
        self.note("signers");
        Ok(self.signers.clone())
    }
    fn input(
        &self,
        plan_id: &str,
        what: Input,
        _exec_uid: u32,
    ) -> Result<Option<Vec<u8>>, ReadFail> {
        self.note(what.name());
        assert_eq!(plan_id, PLAN);
        match self.inputs.get(what.name()) {
            Some(b) if b.len() > what.max() => Err(ReadFail::TooLarge),
            Some(b) => Ok(Some(b.clone())),
            None => Ok(None),
        }
    }
    fn now(&self) -> Option<i64> {
        self.note("now");
        Some(self.now)
    }
    fn snapshots(
        &mut self,
        _config: &str,
        _exec_uid: u32,
    ) -> Result<Vec<RawSnapshot>, &'static str> {
        self.note("snapshots");
        Ok(self.snapshots.clone())
    }
    fn unit(&mut self, name: &str) -> Result<UnitFacts, Failed> {
        self.note("unit");
        self.units.get(name).cloned().ok_or(Failed)
    }
    fn free_bytes(&self, _path: &str) -> Option<u64> {
        self.note("free_bytes");
        Some(self.free)
    }
    fn read_store(&self, f: StoreFile<'_>) -> Result<Option<Vec<u8>>, Failed> {
        self.note("read_store");
        Ok(self.store.get(&Fake::key(f)).cloned())
    }
    fn create_store(&mut self, f: StoreFile<'_>, bytes: &[u8]) -> Result<bool, Failed> {
        self.note("create_store");
        if self.write_fails {
            return Err(Failed);
        }
        let k = Fake::key(f);
        if self.store.contains_key(&k) {
            return Ok(false);
        }
        self.store.insert(k, bytes.to_vec());
        Ok(true)
    }
    fn replace_store(&mut self, f: StoreFile<'_>, bytes: &[u8]) -> Result<(), Failed> {
        self.note("replace_store");
        if self.write_fails {
            return Err(Failed);
        }
        self.store.insert(Fake::key(f), bytes.to_vec());
        Ok(())
    }
}

fn args(inst: &str) -> Vec<OsString> {
    vec!["pezate-runner".into(), inst.into()]
}

fn go(f: &mut Fake) -> crate::Outcome {
    go_as(f, &format!("{PLAN}_1"))
}

fn go_as(f: &mut Fake, inst: &str) -> crate::Outcome {
    f.log.borrow_mut().clear();
    crate::run(&args(inst), f, pezate_pkgver::Format::Deb)
}

/// The calls of a run that passes every check, before its final writes.
fn happy_log() -> Vec<&'static str> {
    let mut f = Fake::new();
    let out = go(&mut f);
    assert_eq!(out.code, NOT_YET_EXECUTABLE);
    let log = f.log.borrow().clone();
    let at = log.iter().position(|c| *c == "create_store").unwrap();
    log[..at].to_vec()
}

#[test]
fn every_check_passes_and_nothing_runs() {
    let mut f = Fake::new();
    let out = go(&mut f);
    assert_eq!(out.code, NOT_YET_EXECUTABLE);
    assert_eq!(out.exit_code(), 150);
    assert!(out.wrote_result);
    assert_eq!(
        out.journal_line(),
        format!("<3>pezate-runner code=runner_not_yet_executable plan_id={PLAN} step=1")
    );
    // The result, in its fixed form.
    let r = f.result().unwrap();
    assert_eq!(r.code, NOT_YET_EXECUTABLE);
    assert_eq!(r.approval_id.as_deref(), Some(ID));
    assert_eq!(r.canon_sha256, Some(plan::hash_bytes(CANON.as_bytes())));
    assert_eq!(r.bash_sha256, Some(h('b')));
    assert_eq!(r.ended_at.as_deref(), Some(NOW));
    assert_eq!(r.runtime_limit_secs, Some(instance::DEFAULT_RUNTIME_SECS));
    assert!(r.started_at.is_none() && r.exit_status.is_none() && r.output.is_none());
    let text = String::from_utf8(f.store[&format!("result/{PLAN}/1")].clone()).unwrap();
    for k in [
        "\"schema\":\"pezate-runner-result/1\"",
        "\"started_at\":null",
        "\"output\":null",
        "\"v10\":null",
        "\"units_checked\":[]",
        "\"bash_sha256_after\":null",
    ] {
        assert!(text.contains(k), "{k} missing in {text}");
    }
    // The markers, in their order: outer arming, inner, outer armed, then
    // the result.
    let log = f.log.borrow().clone();
    let writes: Vec<&str> = log
        .iter()
        .copied()
        .filter(|c| *c == "create_store" || *c == "replace_store")
        .collect();
    assert_eq!(
        writes,
        [
            "create_store",
            "create_store",
            "replace_store",
            "create_store"
        ]
    );
    let outer = store::parse_outer(&f.store[&format!("outer/{ID}")]).unwrap();
    assert_eq!(outer.state, Arm::Armed);
    assert_eq!(outer.snapshot, Some(5));
    assert_eq!(outer.root_subvol_id, 256);
    let inner = store::parse_inner(&f.store[&format!("inner/{ID}")]).unwrap();
    assert_eq!(inner.snapshot, Some(5));
    // Nothing that would run anything was asked for.
    assert!(!log.contains(&"unit"));
}

#[test]
fn the_one_time_marker_refuses_a_second_run() {
    let mut f = Fake::new();
    assert_eq!(go(&mut f).code, NOT_YET_EXECUTABLE);
    let first = f.store.clone();
    // The same approval again: the earlier answer, nothing written, and
    // nothing after the marker read.
    let out = go(&mut f);
    assert_eq!(out.code, NOT_YET_EXECUTABLE);
    assert!(!out.wrote_result);
    assert_eq!(f.store, first);
    assert!(!f.log.borrow().contains(&"stage2.json"));
    // A result for another approval: used up.
    let mut other = f.result().unwrap();
    other.approval_id = Some("f".repeat(32));
    f.set_result(&other);
    assert_eq!(go(&mut f).code, STEP_ALREADY_USED);
    // A result left at `started`: unknown, never run again.
    let mut started = other.clone();
    started.approval_id = Some(ID.into());
    started.code = store::STARTED.into();
    f.set_result(&started);
    assert_eq!(go(&mut f).code, OUTCOME_UNKNOWN);
    // An earlier `ran` of the same approval answers success.
    let mut ran = started.clone();
    ran.code = RAN.into();
    f.set_result(&ran);
    let out = go(&mut f);
    assert_eq!((out.code, out.exit_code()), (ALREADY_RAN, 0));
    // A result that does not parse.
    f.store.insert(format!("result/{PLAN}/1"), b"{}".to_vec());
    assert_eq!(go(&mut f).code, OUTCOME_UNKNOWN);
}

#[test]
fn a_tombstone_refuses() {
    let mut f = Fake::new();
    f.tombstone = Ok(true);
    assert_eq!(go(&mut f).code, APPROVAL_ROLLED_BACK);
    assert!(!f.store.contains_key(&format!("outer/{ID}")));
    let mut f = Fake::new();
    f.tombstone = Err("dir_missing");
    assert_eq!(go(&mut f).code, RUNNER_STORE_UNHEALTHY);
}

#[test]
fn a_tombstone_wins_over_a_step_that_already_ran() {
    let mut f = Fake::new();
    go(&mut f);
    let mut ran = f.result().unwrap();
    ran.approval_id = Some(ID.into());
    ran.code = RAN.into();
    f.set_result(&ran);
    assert_eq!(go(&mut f).code, ALREADY_RAN);
    f.tombstone = Ok(true);
    let out = go(&mut f);
    assert_eq!(out.code, APPROVAL_ROLLED_BACK);
    assert_ne!(out.exit_code(), 0);
}

#[test]
fn the_pid_namespace_check() {
    for (pid, pids) in [(2, vec![2]), (1, vec![1, 500]), (1, vec![]), (77, vec![1])] {
        let mut f = Fake::new();
        f.pid = pid;
        f.pids = pids;
        let out = go(&mut f);
        assert_eq!(out.code, SANDBOX_UNAVAILABLE);
        // Nothing else was looked at, nothing written.
        let log = f.log.borrow().clone();
        assert!(["uid", "pid", "proc_pids"].starts_with(&log), "{log:?}");
        assert!(f.store.is_empty());
    }
}

#[test]
fn time_limit_default_and_cap() {
    assert_eq!(instance::runtime_limit(None), Some(1800));
    assert_eq!(instance::runtime_limit(Some(60)), Some(60));
    assert_eq!(instance::runtime_limit(Some(14_400)), Some(14_400));
    assert_eq!(instance::runtime_limit(Some(14_401)), None);
    assert_eq!(instance::runtime_limit(Some(0)), None);
}

#[test]
fn instance_names() {
    assert_eq!(instance::parse("pp-a-1_0"), Some(("pp-a-1".into(), 0)));
    assert_eq!(instance::parse("pp-a_7"), Some(("pp-a".into(), 7)));
    assert_eq!(instance::parse("pp-a_63"), Some(("pp-a".into(), 63)));
    for bad in [
        "pp-a_07",
        "pp-a_100",
        "pp-a__1",
        "pp-a_1_2",
        "pp-A_1",
        "pp-a_1.service",
        "pp-a\\x2d_1",
        "pp-_1",
        "xx-a_1",
        "pp-a_",
        "pp-a",
        "",
    ] {
        assert_eq!(instance::parse(bad), None, "{bad}");
    }
    let long = format!("pp-{}_1", "a".repeat(61));
    assert!(instance::parse(&long).is_some());
    let longer = format!("pp-{}_1", "a".repeat(62));
    assert!(instance::parse(&longer).is_none());
}

#[test]
fn codes_have_distinct_statuses() {
    for (i, (c, n)) in CODES.iter().enumerate() {
        assert!(*n < 200);
        assert_eq!(*n == 0, is_success(c), "{c}");
        for (d, m) in &CODES[i + 1..] {
            assert_ne!(c, d);
            if *n != 0 {
                assert_ne!(n, m, "{c} and {d}");
            }
        }
    }
}

type Mutate = fn(&mut Fake);

fn markers_with_snapshot(f: &mut Fake, n: u32) {
    let hash = plan::hash(&plan::parse(&f.inputs["procedure.json"]).unwrap()).unwrap();
    let o = store::Outer {
        schema: store::OUTER_SCHEMA.into(),
        state: Arm::Arming,
        approval_id: ID.into(),
        plan_id: PLAN.into(),
        plan_hash: hash.clone(),
        snapshot: Some(n),
        root_subvol_id: 256,
        first_step: 1,
    };
    let i = store::Inner {
        schema: store::INNER_SCHEMA.into(),
        approval_id: ID.into(),
        plan_hash: hash,
        snapshot: Some(n),
    };
    f.store
        .insert(format!("outer/{ID}"), plan::canonical_of(&o).unwrap());
    f.store
        .insert(format!("inner/{ID}"), plan::canonical_of(&i).unwrap());
}

/// One refusal per check, in the order of the checks.
fn refusals() -> Vec<(&'static str, &'static str, Mutate)> {
    vec![
        ("not root", NOT_ROOT, |f| f.uid = 1000),
        ("pid", SANDBOX_UNAVAILABLE, |f| f.pid = 3),
        ("placement", STATE_INSIDE_SNAPSHOT, |f| {
            f.placement = Err("same_subvolume")
        }),
        ("inner dir mode", RUNNER_STORE_UNHEALTHY, |f| {
            f.facts.get_mut(crate::INNER_DIR).unwrap().mode = 0o755
        }),
        ("inner dir device", MARKER_OUTSIDE_SNAPSHOT, |f| {
            f.facts.get_mut(crate::INNER_DIR).unwrap().dev = 99
        }),
        ("lock", BUSY, |f| f.lock = Lock::Busy),
        ("config", CONFIG_INVALID, |f| f.config = "[nope]\n".into()),
        ("l3 off", LEVEL_B_DISABLED, |f| {
            f.config = "[level_b]\nenabled = false\n".into()
        }),
        ("stage1 missing", INPUT_MISSING, |f| {
            f.inputs.remove("stage1.json");
        }),
        ("stage1 too large", INPUT_TOO_LARGE, |f| {
            f.inputs.insert("stage1.json", vec![b' '; 70 * 1024]);
        }),
        ("signature", SIGNATURE_INVALID, |f| {
            let msg = f.inputs["stage1.json"].clone();
            f.inputs.insert("stage1.sig", sign(&key(9), &msg));
        }),
        ("record", RECORD_INVALID, |f| {
            let msg = b"{\"a\":1}".to_vec();
            f.inputs.insert("stage1.sig", sign(&key(1), &msg));
            f.inputs.insert("stage1.json", msg);
        }),
        ("backend", RESTORE_BACKEND_CHANGED, |f| {
            f.config = "[snapshot]\nbackend = \"none\"\n".into()
        }),
        ("procedure missing", INPUT_MISSING, |f| {
            f.inputs.remove("procedure.json");
        }),
        ("procedure spacing", PLAN_NOT_CANONICAL, |f| {
            f.inputs.get_mut("procedure.json").unwrap().insert(0, b' ');
        }),
        ("procedure changed", PLAN_HASH_MISMATCH, |f| {
            let mut p: Procedure = plan::parse(&f.inputs["procedure.json"]).unwrap();
            p.inventory_hash = h('d');
            f.inputs
                .insert("procedure.json", plan::canonical(&p).unwrap());
        }),
        ("host", WRONG_HOST, |f| f.host_id = "2".repeat(32)),
        ("host id file missing", WRONG_HOST, |f| {
            f.host_id_err = Some(pezate_exec_host::runner_host_id::MISSING)
        }),
        ("expired", APPROVAL_EXPIRED, |f| {
            f.now = pezate_ipc::utc::parse("2026-11-28T00:00:00Z").unwrap()
        }),
        ("tombstone", APPROVAL_ROLLED_BACK, |f| {
            f.tombstone = Ok(true)
        }),
        ("inner without outer", APPROVAL_STATE_UNKNOWN, |f| {
            f.store.insert(format!("inner/{ID}"), b"x".to_vec());
        }),
        ("stage2 missing", SECOND_STAGE_MISSING, |f| {
            f.inputs.remove("stage2.sig");
        }),
        ("second signer", SECOND_SIGNER_SAME, |f| {
            f.config = "[approval]\nsecond_signer = \"other\"\n".into()
        }),
        ("trial", TRIAL_MISSING, |f| {
            f.inputs.get_mut("trial.json").unwrap().push(b' ');
        }),
        ("scripts", SCRIPT_HASH_MISMATCH, |f| {
            f.inputs.insert("scripts.json", b"[]".to_vec());
        }),
        ("parent writable", PATH_NOT_ALLOWED, |f| {
            f.facts.get_mut("/srv/app").unwrap().mode = 0o775
        }),
        ("snapshot", SNAPSHOT_NOT_OURS, |f| {
            f.snapshots = vec![snapshot(5, EXEC + 1, f.now - 60)]
        }),
        ("snapshot changed", SNAPSHOT_CHANGED, |f| {
            markers_with_snapshot(f, 4)
        }),
        ("bash", BASH_MISMATCH, |f| {
            f.facts.get_mut("/usr/bin/bash").unwrap().sha256 = Some(h('e'))
        }),
        ("prestate", PRESTATE_MISMATCH, |f| {
            f.names.insert("/srv/app/conf".into(), vec!["old".into()]);
        }),
        ("space", DISK_SPACE_LOW, |f| f.free = 1),
    ]
}

#[test]
fn each_check_refuses_and_the_first_failure_wins() {
    let happy = happy_log();
    let mut last = 0;
    for (what, code, mutate) in refusals() {
        let mut f = Fake::new();
        mutate(&mut f);
        let out = go(&mut f);
        assert_eq!(out.code, code, "{what}");
        assert!(!is_success(out.code));
        assert_eq!(out.exit_code(), exit_code(code));
        // The calls made are the start of a passing run's calls, then at
        // most the result: nothing after the failing check was read.
        let log = f.log.borrow().clone();
        // The result write reads the clock for `ended_at`.
        let mut body = log.clone();
        if body.last() == Some(&"create_store") {
            body.pop();
            assert_eq!(body.pop(), Some("now"), "{what}");
        }
        assert!(happy.starts_with(&body), "{what}: {log:?}");
        assert!(body.len() <= happy.len(), "{what}");
        // The cases are listed in the order of the checks.
        assert!(body.len() >= last, "{what} is out of order");
        last = body.len();
        // No marker is ever written by a refusal.
        assert!(!log.contains(&"replace_store"), "{what}");
        assert_eq!(
            log.iter().filter(|c| **c == "create_store").count(),
            usize::from(f.result().is_some()),
            "{what}"
        );
        // A refusal once the lock is held is the step's result; before,
        // nothing is written.
        let after_lock = log.contains(&"lock") && code != BUSY;
        assert_eq!(f.result().is_some(), after_lock, "{what}");
        if let Some(r) = f.result() {
            assert_eq!(r.code, code);
        }
    }
}

#[test]
fn bad_instance_and_steps_that_are_not_script_steps() {
    let mut f = Fake::new();
    let out = go_as(&mut f, "pp-test-1_01");
    assert_eq!((out.code, out.plan_id), (BAD_INSTANCE, None));
    let mut f = Fake::new();
    let out = crate::run(&[OsString::from("x")], &mut f, pezate_pkgver::Format::Deb);
    assert_eq!(out.code, BAD_INSTANCE);
    let mut f = Fake::new();
    assert_eq!(go_as(&mut f, "pp-test-1_0").code, STEP_NOT_LEVEL_B);
    let mut f = Fake::new();
    assert_eq!(go_as(&mut f, "pp-test-1_9").code, BAD_INSTANCE);
}

#[test]
fn a_result_that_cannot_be_written() {
    let mut f = Fake::new();
    f.write_fails = true;
    assert_eq!(go(&mut f).code, STATE_WRITE_FAILED);
    let mut f = Fake::new();
    f.write_fails = true;
    f.free = 0;
    assert_eq!(go(&mut f).code, STATE_WRITE_FAILED);
}

#[test]
fn an_arming_marker_with_its_inner_marker_goes_on() {
    let mut f = Fake::new();
    markers_with_snapshot(&mut f, 5);
    assert_eq!(go(&mut f).code, NOT_YET_EXECUTABLE);
    let outer = store::parse_outer(&f.store[&format!("outer/{ID}")]).unwrap();
    assert_eq!(outer.state, Arm::Armed);
}

#[test]
fn markers_read_in_the_fixed_table() {
    let mut f = Fake::new();
    assert_eq!(go(&mut f).code, NOT_YET_EXECUTABLE);
    let outer = f.store[&format!("outer/{ID}")].clone();
    let inner = f.store[&format!("inner/{ID}")].clone();
    let hash = store::parse_outer(&outer).unwrap().plan_hash;
    let read = |o: Option<&[u8]>, i: Option<&[u8]>, root: u64| {
        store::read_markers(Ok(o), Ok(i), ID, PLAN, &hash, root)
    };
    let refuse = store::Markers::Refuse;
    assert_eq!(read(None, None, 256), store::Markers::First);
    assert!(matches!(
        read(Some(&outer), Some(&inner), 256),
        store::Markers::Continue(_)
    ));
    assert_eq!(read(Some(&outer), None, 256), refuse(APPROVAL_ROLLED_BACK));
    assert_eq!(
        read(None, Some(&inner), 256),
        refuse(APPROVAL_STATE_UNKNOWN)
    );
    assert_eq!(
        read(Some(b"{"), Some(&inner), 256),
        refuse(APPROVAL_STATE_UNKNOWN)
    );
    assert_eq!(
        read(Some(&outer), Some(&inner), 300),
        refuse(APPROVAL_ROLLED_BACK)
    );
    let mut arming = store::parse_outer(&outer).unwrap();
    arming.state = Arm::Arming;
    let arming = plan::canonical_of(&arming).unwrap();
    assert!(matches!(
        read(Some(&arming), Some(&inner), 256),
        store::Markers::Advance(_)
    ));
    assert_eq!(read(Some(&arming), None, 256), refuse(APPROVAL_ROLLED_BACK));
    assert_eq!(
        store::read_markers(Err(Failed), Ok(None), ID, PLAN, &hash, 256),
        refuse(APPROVAL_STATE_UNKNOWN)
    );
}

#[test]
fn places_a_script_step_may_not_write() {
    for (path, why) in [
        ("/etc/shadow", "a secret"),
        ("/var/lib/pezate-exec/state.json", "the executor's state"),
        ("/var/lib/pezate-runner/x", "the runner's store"),
        ("/etc/systemd/system/x.service", "the path policy"),
        ("/home/u/a", "a home"),
        // A directory too shallow to have its entries changed.
        ("/srv/a.conf", "a shallow directory"),
    ] {
        let mut f = Fake::with(trial_step(path));
        assert_eq!(go(&mut f).code, PATH_NOT_ALLOWED, "{why}");
    }
    // A second stage cannot open a place that is never writable.
    let mut item = trial_step(TARGET);
    item.opened = vec!["/var/lib/pezate-exec".into()];
    let mut f = Fake::with(item);
    assert_eq!(go(&mut f).code, PATH_NOT_ALLOWED);
    // A mount inside the directory.
    let mut f = Fake::new();
    f.mountinfo
        .push_str("40 29 0:30 / /srv/app/conf/cache rw - tmpfs tmpfs rw\n");
    assert_eq!(go(&mut f).code, PATH_NOT_ALLOWED);
    // A link where the trial saw nothing.
    let mut f = Fake::new();
    f.facts.insert(
        TARGET.into(),
        Facts {
            kind: Kind::Symlink,
            target: Some("/etc/shadow".into()),
            ..dir_facts(0o777)
        },
    );
    assert_eq!(go(&mut f).code, PATH_NOT_ALLOWED);
    // A directory owned by another user on the way.
    let mut f = Fake::new();
    f.facts.get_mut("/srv/app/conf").unwrap().uid = 1000;
    assert_eq!(go(&mut f).code, PATH_NOT_ALLOWED);
}

#[test]
fn malformed_or_oversized_inputs() {
    let cases: Vec<(&str, Vec<u8>, &str)> = vec![
        ("stage1.sig", vec![b'x'; 9 * 1024], INPUT_TOO_LARGE),
        ("stage1.sig", b"garbage".to_vec(), SIGNATURE_INVALID),
        (
            "procedure.json",
            vec![b' '; 2 * 1024 * 1024],
            INPUT_TOO_LARGE,
        ),
        ("procedure.json", b"[".to_vec(), PLAN_INVALID),
        ("stage2.json", vec![b' '; 70 * 1024], INPUT_TOO_LARGE),
        ("trial.json", vec![b' '; 2 * 1024 * 1024], TRIAL_MISSING),
        ("trial.json", b"{".to_vec(), TRIAL_MISSING),
        (
            "scripts.json",
            vec![b' '; pezate_ipc::MAX_STORED_SCRIPTS + 1],
            SCRIPT_HASH_MISMATCH,
        ),
        (
            "scripts.json",
            b"[{\"step\":1}]".to_vec(),
            SCRIPT_HASH_MISMATCH,
        ),
    ];
    for (name, bytes, code) in cases {
        let mut f = Fake::new();
        f.inputs.insert(name, bytes);
        assert_eq!(go(&mut f).code, code, "{name}");
    }
}

#[test]
fn units_by_every_name() {
    let mut f = Fake::new();
    let u = |id: &str, names: &[&str], deps: &[&str]| UnitFacts {
        id: id.into(),
        names: names.iter().map(|s| s.to_string()).collect(),
        dependents: deps.iter().map(|s| s.to_string()).collect(),
    };
    f.units.insert(
        "web.service".into(),
        u("web.service", &["web.service"], &[]),
    );
    f.units.insert(
        "alias.service".into(),
        u(
            "alias.service",
            &["alias.service", "systemd-x.service"],
            &[],
        ),
    );
    f.units.insert(
        "bound.service".into(),
        u("bound.service", &["bound.service"], &["sshd.service"]),
    );
    let r = |verb: &str, name: &str| UnitRef {
        verb: verb.into(),
        name: name.into(),
    };
    assert!(units_ok(&mut f, &[r("restart", "web.service")]).is_ok());
    assert_eq!(
        units_ok(&mut f, &[r("start", "alias.service")]),
        Err(UNIT_ALIAS_DENIED)
    );
    assert_eq!(
        units_ok(&mut f, &[r("start", "gone.service")]),
        Err(UNIT_UNKNOWN)
    );
    assert!(pezate_unit_policy::is_protected_stop_unit("sshd.service"));
    assert_eq!(
        units_ok(&mut f, &[r("stop", "bound.service")]),
        Err(PROTECTED_UNIT_DENIED)
    );
    assert!(units_ok(&mut f, &[r("restart", "bound.service")]).is_ok());
}

#[test]
fn blocked_places_by_text() {
    use crate::places::blocked;
    let open = |p: &[&str]| p.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert!(blocked("/etc/shadow", &[]));
    assert!(!blocked("/etc/shadow", &open(&["/etc/shadow"])));
    assert!(blocked("/etc/ssh/ssh_host_ed25519_key", &[]));
    assert!(blocked("/etc/sudoers.d/x", &[]));
    assert!(!blocked("/etc/sudoers.d/x", &open(&["/etc/sudoers.d"])));
    // Never opened, whatever the second stage says.
    for p in [
        "/var/lib/pezate-exec/x",
        "/etc/pezate/signers.d/a.pub",
        "/proc/1/mem",
        "/var/lib/pezate-runner-root/x",
    ] {
        assert!(blocked(p, &open(&[p, "/"])), "{p}");
    }
    assert!(!blocked("/srv/app/conf/a.conf", &[]));
    // Whole components only.
    assert!(
        !blocked("/var/lib/pezate-runnerx/a", &[])
            || pezate_path_policy::refused("/var/lib/pezate-runnerx/a")
    );
}

fn dir_entry(path: &str, mode: u32) -> TrialEntry {
    TrialEntry {
        mode,
        nlink: 2,
        ..entry(path, TrialKind::Dir)
    }
}

fn link_entry(path: &str, target: &str) -> TrialEntry {
    TrialEntry {
        target: Some(target.into()),
        mode: 0o777,
        nlink: 1,
        ..entry(path, TrialKind::Symlink)
    }
}

/// The usual step, with `extra` written too (state after, before), kept
/// sorted by path.
fn step_with(extra: &[(TrialEntry, TrialEntry)]) -> TrialStep {
    let mut item = trial_step(TARGET);
    for (w, b) in extra {
        item.written.push(w.clone());
        item.before.push(b.clone());
    }
    item.written.sort_by(|a, b| a.path.cmp(&b.path));
    item.before.sort_by(|a, b| a.path.cmp(&b.path));
    item
}

#[test]
fn a_written_directory_has_the_limits_of_rw_dirs() {
    let data = "/srv/app/data";
    let chmod = (dir_entry(data, 0o750), dir_entry(data, 0o755));
    // Three components, nothing mounted below: allowed (its mode changed).
    let mut f = Fake::with(step_with(std::slice::from_ref(&chmod)));
    f.facts.insert(data.into(), dir_facts(0o755));
    assert_eq!(go(&mut f).code, NOT_YET_EXECUTABLE);
    // A mount below it.
    let mut f = Fake::with(step_with(std::slice::from_ref(&chmod)));
    f.facts.insert(data.into(), dir_facts(0o755));
    f.mountinfo
        .push_str("40 29 0:30 / /srv/app/data/cache rw - tmpfs tmpfs rw\n");
    assert_eq!(go(&mut f).code, PATH_NOT_ALLOWED);
    // Too shallow, a directory after or before (its mode changed, or it
    // was removed): everything below it would be writable.
    for (w, b) in [
        (dir_entry("/srv/app", 0o750), dir_entry("/srv/app", 0o755)),
        (
            entry("/srv/app", TrialKind::Absent),
            dir_entry("/srv/app", 0o755),
        ),
    ] {
        let mut f = Fake::with(step_with(&[(w, b)]));
        assert_eq!(go(&mut f).code, PATH_NOT_ALLOWED);
    }
    // Made by the step, three components: allowed.
    let made = "/srv/app/made";
    let item = step_with(&[(dir_entry(made, 0o755), entry(made, TrialKind::Absent))]);
    let mut f = Fake::with(item);
    assert_eq!(go(&mut f).code, NOT_YET_EXECUTABLE);
}

#[test]
fn a_written_link_needs_its_directory_in_rw_dirs_and_is_not_made_writable() {
    let link = "/srv/app/conf/link";
    let made = (
        link_entry(link, "/etc/shadow"),
        entry(link, TrialKind::Absent),
    );
    // Its directory is in rw_dirs (with the new name): allowed, and the
    // link is not among the paths made writable.
    let mut item = step_with(std::slice::from_ref(&made));
    item.rw_dirs[0].after = vec!["a.conf".into(), "link".into()];
    assert!(!crate::places::writable_paths(&item).contains(&link));
    assert_eq!(
        crate::places::writable_paths(&item),
        ["/srv/app/conf", TARGET]
    );
    let mut f = Fake::with(item);
    assert_eq!(go(&mut f).code, NOT_YET_EXECUTABLE);
    // A link in a directory that is not in rw_dirs: refused.
    let other = "/srv/app/data/link";
    let item = step_with(&[(
        link_entry(other, "/etc/shadow"),
        entry(other, TrialKind::Absent),
    )]);
    let mut f = Fake::with(item);
    f.facts.insert("/srv/app/data".into(), dir_facts(0o755));
    assert_eq!(go(&mut f).code, PATH_NOT_ALLOWED);
    // A link there before, replaced by a file: refused the same way.
    let item = step_with(&[(entry(other, TrialKind::File), link_entry(other, "/srv/x"))]);
    let mut f = Fake::with(item);
    f.facts.insert("/srv/app/data".into(), dir_facts(0o755));
    f.facts.insert(
        other.into(),
        Facts {
            kind: Kind::Symlink,
            mode: 0o777,
            nlink: 1,
            target: Some("/srv/x".into()),
            ..dir_facts(0)
        },
    );
    assert_eq!(go(&mut f).code, PATH_NOT_ALLOWED);
}

mod real_host_id {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use pezate_exec_host::runner_host_id as rh;

    use crate::host::Host;
    use crate::real::RealHost;

    const ID: &str = "00000000000000000000000000000001";

    struct Dir(PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir(tag: &str) -> Dir {
        let d =
            std::env::temp_dir().join(format!("pezate-runner-hostid-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn put(d: &Dir, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let p = d.0.join(name);
        std::fs::write(&p, bytes).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    fn me() -> u32 {
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    /// The real host's answer for `path`, owned by `owner`.
    fn read(path: &Path, owner: u32) -> Result<String, &'static str> {
        RealHost::new()
            .unwrap()
            .with_host_id_file(path.to_path_buf(), owner)
            .host_id()
    }

    #[test]
    fn the_file_is_root_s_and_beside_the_tombstones() {
        assert_eq!(rh::OWNER, 0);
        assert_eq!(
            Path::new(rh::RUNNER_HOST_ID_FILE).parent(),
            Some(Path::new(crate::STORE_DIR))
        );
    }

    #[test]
    fn each_bad_file_is_refused() {
        let d = dir("each");
        let good = put(&d, "good", format!("{ID}\n").as_bytes(), 0o644);
        assert_eq!(std::fs::metadata(&good).unwrap().uid(), me());
        assert_eq!(read(&good, me()).as_deref(), Ok(ID));
        // Missing.
        assert_eq!(read(&d.0.join("none"), me()), Err(rh::MISSING));
        // A link to a good file.
        let link = d.0.join("link");
        std::os::unix::fs::symlink(&good, &link).unwrap();
        assert_eq!(read(&link, me()), Err(rh::LINK));
        // Another owner: production asks for root, which this file is not.
        assert_eq!(read(&good, me().wrapping_add(1)), Err(rh::WRONG_OWNER));
        // Group-writable.
        let w = put(&d, "w", format!("{ID}\n").as_bytes(), 0o664);
        assert_eq!(read(&w, me()), Err(rh::WRITABLE));
        // Bad form.
        let bad = put(&d, "bad", format!("g{}\n", &ID[1..]).as_bytes(), 0o644);
        assert_eq!(read(&bad, me()), Err(rh::INVALID));
        // Too long.
        let long = put(&d, "long", format!("{ID}\n{ID}\n").as_bytes(), 0o644);
        assert_eq!(read(&long, me()), Err(rh::INVALID));
    }
}

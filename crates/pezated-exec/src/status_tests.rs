// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! `status` on `admin.sock` over a real socket: the procedures it carries
//! and their fields, and the sockets that do not answer it. Self-contained
//! (its own fake host and environment) so it does not depend on the
//! helpers of `tests.rs`.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use pezate_exec::{Change, FileInfo, Host, HostError, Packages, Resolution, Rollback, Shown};
use pezate_ipc::{AdminRequest, AuditRequest, ErrorBody, ExecStatus, PlanRequest, State};
use pezate_plan_model::{
    self as plan, CheckStep, PackageAction, PackageStep, Procedure, Step, UnitAction,
};
use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};

use crate::dhost::{Inner, StatusReply};
// Every wait and read timeout, as in tests.rs; waits still end as soon as
// their condition holds.
use crate::server::{Kind, Options, Policy, SocketSpec};
use crate::tests::{write_polkit_applied, PATIENCE};
use crate::{start, Daemon};

const INV: &str = "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const HEAD: &str = "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
const NOW: &str = "2026-11-21T04:00:00Z";

/// Upgrades fail; a rollback then waits for the reboot.
struct Fake {
    ids: u32,
    /// The code [`Host::snapshot_access`] fails with now; `None` allows.
    access: Arc<Mutex<Option<&'static str>>>,
    /// How many snapshots were taken.
    created: Arc<AtomicU32>,
}

impl Inner for Fake {}

impl Host for Fake {
    fn file_writable(&self, _path: &str) -> Result<bool, HostError> {
        Ok(true)
    }
    fn file_selinux_labelled(&self, _path: &str) -> Result<bool, HostError> {
        Ok(false)
    }
    fn root_subvolume(&self) -> Result<pezate_exec::RootSubvolume, HostError> {
        pezate_exec::RootSubvolume::new(256, "/@").ok_or(HostError { code: "bad_fake" })
    }
    fn btrfs_present(&self) -> bool {
        true
    }
    fn boot_config(&self) -> Result<(), pezate_exec::BootFinding> {
        Ok(())
    }
    fn package_boot_class(
        &self,
        _name: &str,
        _arch: Option<&str>,
    ) -> Result<Option<&'static str>, HostError> {
        Ok(None)
    }
    fn now(&self) -> String {
        NOW.into()
    }
    fn random_id(&mut self) -> Result<String, HostError> {
        self.ids += 1;
        Ok(format!("{:032x}", self.ids + 5000))
    }
    fn packages(&self) -> Result<Packages, HostError> {
        Ok(Packages {
            inventory_hash: INV.into(),
            installed: [
                ("openssl".to_string(), "3.0.13-1".to_string()),
                ("zlib1g".to_string(), "1.2.13-1".to_string()),
            ]
            .into_iter()
            .collect(),
            ambiguous: vec![],
            held: vec![],
            partway: Default::default(),
        })
    }
    fn resolve(&self, ups: &[(String, String)]) -> Result<Resolution, HostError> {
        Ok(Resolution {
            changes: ups
                .iter()
                .map(|(n, to)| Change {
                    name: n.clone(),
                    arch: "amd64".into(),
                    from: Some("3.0.13-1".into()),
                    to: Some(to.clone()),
                    origin: None,
                    files: None,
                })
                .collect(),
            pins_by_pattern: false,
        })
    }
    fn snapshot(&mut self) -> Result<String, HostError> {
        self.created.fetch_add(1, Ordering::SeqCst);
        Ok("42".into())
    }
    fn snapshot_access(&mut self) -> Result<(), HostError> {
        match *self.access.lock().unwrap() {
            Some(code) => Err(HostError { code }),
            None => Ok(()),
        }
    }
    fn apply(&mut self, _: &Resolution) -> Result<(), HostError> {
        Err(HostError {
            code: "fake_failure",
        })
    }
    fn package_manager_busy(&mut self) -> Result<bool, HostError> {
        Ok(false)
    }
    fn dpkg_interrupted(&self) -> Result<u32, HostError> {
        Ok(0)
    }
    fn hold(&mut self, _: &str, _: bool) -> Result<(), HostError> {
        Err(HostError {
            code: "not_implemented",
        })
    }
    fn unit(&mut self, _: UnitAction, _: &str) -> Result<(), HostError> {
        Err(HostError {
            code: "not_implemented",
        })
    }
    fn file_info(&self, _: &str) -> Result<FileInfo, HostError> {
        Ok(FileInfo {
            exists: false,
            executable: false,
            in_snapshot: true,
            other_xattr: false,
        })
    }
    fn write_file(&mut self, _: &str, _: Option<&str>, _: &str) -> Result<(), HostError> {
        Err(HostError {
            code: "not_implemented",
        })
    }
    fn check(&mut self, _: &CheckStep) -> Result<(), HostError> {
        Ok(())
    }
    fn package_units(&self, _: &str, _: Option<&str>) -> Result<Vec<String>, HostError> {
        Ok(vec![])
    }
    fn unit_status(&mut self, _: &str) -> Result<pezate_exec::UnitStatus, HostError> {
        Ok(pezate_exec::UnitStatus {
            state: pezate_exec::UnitState::Active,
            failed: false,
            oneshot: false,
            success: true,
            main_start: 1,
        })
    }
    fn ephemeral_port_range(&self) -> (u16, u16) {
        pezate_exec::DEFAULT_EPHEMERAL_PORTS
    }
    fn sleep(&mut self, _: u64) {}
    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
        Ok(vec![])
    }
    fn failed_units(&mut self) -> Result<u32, HostError> {
        Ok(0)
    }
    fn healthcheck_definitions(&mut self, profiles: &[String]) -> pezate_exec::Definitions {
        pezate_exec::Definitions {
            settings: Ok("sha256:settings".into()),
            profiles: profiles
                .iter()
                .map(|p| (p.clone(), Ok(format!("sha256:{p}"))))
                .collect(),
        }
    }
    fn rollback(&mut self, _: &str) -> Result<Rollback, HostError> {
        Ok(Rollback::NeedsReboot)
    }
    fn check_snapshot(&mut self, _: &str, _: &str) -> Result<(), HostError> {
        Ok(())
    }
    fn same_subvolume_as_root(&self, _: &str) -> pezate_exec::Placement {
        pezate_exec::Placement::Separate
    }
    fn boot_id(&self) -> Result<String, HostError> {
        Ok("boot-1".into())
    }
    fn rollback_target(&mut self) -> Option<String> {
        Some("43".into())
    }
    fn snapshot_position(&mut self) -> Result<pezate_exec::SnapshotPosition, HostError> {
        Ok(pezate_exec::SnapshotPosition {
            default: Some("43".into()),
            booted: Some("41".into()),
        })
    }
    fn persist(&mut self, _: &[u8]) -> Result<(), HostError> {
        panic!("the daemon's host writes the state, not the inner host");
    }
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn me() -> (u32, u32) {
    (crate::env::my_uid().unwrap(), crate::env::my_gid().unwrap())
}

fn mkdir(p: &Path, mode: u32) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn write(p: &Path, bytes: &[u8]) {
    std::fs::write(p, bytes).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
}

struct Env {
    root: PathBuf,
    run: PathBuf,
    opts: Options,
    key: PrivateKey,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.run);
    }
}

fn env() -> Env {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let id = format!("{}-{n}", std::process::id());
    let root = std::env::temp_dir().join(format!("pezated-status-{id}"));
    let _ = std::fs::remove_dir_all(&root);
    // sun_path is 108 bytes: keep the runtime directory short.
    let run = PathBuf::from(format!("/tmp/claude-{}/pzs-{id}", me().0));
    let _ = std::fs::remove_dir_all(&run);
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&[9; 32]));
    mkdir(&root.join("etc/signers.d"), 0o755);
    // A host declared PL1: procedures apply.
    write(
        &root.join("etc/pezate.toml"),
        crate::tests::HOST_PL1.as_bytes(),
    );
    write_polkit_applied(&root.join("etc"), b"");
    let public = format!("{}\n", key.public_key().to_openssh().unwrap());
    write(&root.join("etc/signers.d/k0.pub"), public.as_bytes());
    mkdir(&root.join("state"), 0o700);
    mkdir(&root.join("log"), 0o750);
    mkdir(&run, 0o755);
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        mkdir(&run.join(k.dir()), 0o2750);
    }
    let (uid, gid) = me();
    let spec = SocketSpec {
        dir_group: gid,
        mode: 0o660,
        policy: Policy {
            uids: vec![uid],
            any: false,
            deny_uids: vec![],
        },
    };
    let opts = Options {
        config_dir: root.join("etc"),
        config_name: "pezate.toml".into(),
        config_owner: uid,
        config_group: gid,
        state_dir: root.join("state"),
        state_owner: uid,
        log_dir: root.join("log"),
        log_owner: uid,
        runtime_dir: run.clone(),
        runtime_owner: uid,
        notify_dir: root.join("notify"),
        audit_notice: run.join("audit").join("notice"),
        host_id_file: run.join("host_id"),
        machine_id_file: root.join("machine-id"),
        runner_host_id_file: None,
        runner_host_id_owner: 0,
        plan: spec.clone(),
        admin: spec.clone(),
        audit: spec,
        format: pezate_pkgver::Format::Deb,
        max_pending: 32,
        request_deadline: 2 * PATIENCE,
        io_timeout: 2 * PATIENCE,
        core_wait: 2 * PATIENCE,
        journal: false,
        rules_recheck: PATIENCE,
        verify_poll: crate::tests::VERIFY_POLL,
        placement_probe: None,
        auto_gate: None,
        data_judge: None,
        log_space: None,
        log_space_every: std::time::Duration::ZERO,
    };
    Env {
        root,
        run,
        opts,
        key,
    }
}

impl Env {
    fn start(&self) -> Daemon {
        self.start_with(&Arc::default(), &Arc::default())
    }

    /// Start with the snapshot permission in `access` (the test may change
    /// it while the daemon runs); `created` counts the snapshots taken.
    fn start_with(
        &self,
        access: &Arc<Mutex<Option<&'static str>>>,
        created: &Arc<AtomicU32>,
    ) -> Daemon {
        let (access, created) = (access.clone(), created.clone());
        start(self.opts.clone(), move |_, _| {
            Ok(Fake {
                ids: 0,
                access,
                created,
            })
        })
        .unwrap()
    }
}

fn raw(path: &Path, line: &[u8]) -> Vec<u8> {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    s.write_all(line).unwrap();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    buf
}

fn call<R, T>(d: &Daemon, k: Kind, req: &R) -> Result<T, ErrorBody>
where
    R: serde::Serialize + pezate_ipc::Fields,
    T: for<'de> serde::Deserialize<'de>,
{
    let line = pezate_ipc::encode_request(req).unwrap();
    let out = raw(&d.socket(k), &line);
    let r: pezate_ipc::Response<T> = pezate_ipc::parse_response(&out).unwrap();
    match (r.result, r.error) {
        (Some(v), _) => Ok(v),
        (None, Some(e)) => Err(e),
        _ => panic!("empty response"),
    }
}

fn status(d: &Daemon) -> StatusReply {
    call(d, Kind::Admin, &AdminRequest::Status {}).unwrap()
}

fn submit(d: &Daemon, id: &str) {
    // pp-2 is for another package, so that it waits beside pp-1: a newer
    // procedure for the same package would replace the waiting one.
    let (name, from) = if id == "pp-2" {
        ("zlib1g", "1.2.13-1")
    } else {
        ("openssl", "3.0.13-1")
    };
    let p = Procedure {
        schema: plan::SCHEMA.into(),
        plan_id: id.into(),
        host_id: status(d).host_id,
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: INV.into(),
        steps: vec![
            Step::Snapshot {},
            Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: name.into(),
                from: from.into(),
                to: Some(format!("{from}.1")),
                // pp-2 says it fixes two CVEs, pp-1 none.
                cves: if id == "pp-2" {
                    vec!["CVE-2099-0001".into(), "CVE-2099-0002".into()]
                } else {
                    vec![]
                },
            }),
        ],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    let bytes = plan::canonical(&p).unwrap();
    let _: pezate_ipc::Empty = call(
        d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes.clone()).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
    .unwrap();
    let _: pezate_ipc::Empty = call(
        d,
        Kind::Audit,
        &AuditRequest::Result {
            plan_id: id.into(),
            plan_hash: plan::hash_bytes(&bytes),
            outcome: pezate_ipc::AuditOutcome::NoLevelBSteps,
            reason: None,
            marks: vec![],
            request_sha256: None,
            answer_sha256: None,
        },
    )
    .unwrap();
}

fn approve(d: &Daemon, key: &PrivateKey, id: &str) {
    let shown: Shown = call(d, Kind::Admin, &AdminRequest::Show { plan_id: id.into() }).unwrap();
    let sig = key
        .sign(
            pezate_approval::NAMESPACE,
            HashAlg::Sha512,
            shown.record.as_bytes(),
        )
        .unwrap()
        .to_pem(LineEnding::LF)
        .unwrap();
    let _: State = call(
        d,
        Kind::Admin,
        &AdminRequest::Approve {
            plan_id: id.into(),
            plan_hash: shown.plan_hash,
            txn_hash: shown.txn_hash,
            signature: sig,
        },
    )
    .unwrap();
}

#[test]
fn status_carries_each_procedure_with_its_run_fields() {
    let e = env();
    let d = e.start();
    submit(&d, "pp-1");
    submit(&d, "pp-2");
    let s = status(&d);
    assert_eq!(s.plans.len(), 2);
    // The restore method the executor runs with (no `snapshot.backend`
    // in the configuration: the default), and for each procedure how
    // many CVE ids its package steps name.
    assert_eq!(s.restore_backend.as_deref(), Some("snapper"));
    assert_eq!(
        s.plans
            .iter()
            .map(|p| (p.plan_id.as_str(), p.cves_claimed))
            .collect::<Vec<_>>(),
        [("pp-1", Some(0)), ("pp-2", Some(2))]
    );
    let p = &s.plans[0];
    assert_eq!((p.plan_id.as_str(), p.state), ("pp-1", State::Pending));
    assert!(plan::is_sha256(&p.plan_hash));
    for absent in [
        &p.reason,
        &p.failure,
        &p.approved_at,
        &p.snapshot,
        &p.rollback,
    ] {
        assert_eq!(absent, &None);
    }

    approve(&d, &e.key, "pp-1");
    let t = Instant::now();
    let p = loop {
        let s = status(&d);
        let p = s
            .plans
            .iter()
            .find(|p| p.plan_id == "pp-1")
            .unwrap()
            .clone();
        if !matches!(
            p.state,
            State::Approved | State::Running | State::RollingBack
        ) {
            break p;
        }
        assert!(t.elapsed() < PATIENCE, "run did not end");
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(p.state, State::AwaitingReboot);
    assert_eq!(p.reason.as_deref(), Some("fake_failure"));
    assert_eq!(p.failure.as_deref(), Some("fake_failure"));
    assert_eq!(p.approved_at.as_deref(), Some(NOW));
    assert_eq!(p.snapshot.as_deref(), Some("42"));
    assert_eq!(p.rollback.as_deref(), Some("rolled_back"));

    // The same answer as `list`, from the same saved state.
    let s = status(&d);
    assert!(s.paused, "a rollback waiting for reboot pauses");
    let listed: Vec<crate::view::Listed> =
        call(&d, Kind::Admin, &AdminRequest::List { state: None }).unwrap();
    assert_eq!(listed, s.plans);

    // The wire form is the one clients read, strictly.
    let line = pezate_ipc::encode_ok(&s).unwrap();
    let back: pezate_ipc::Response<ExecStatus> = pezate_ipc::parse_response(&line).unwrap();
    assert_eq!(back.result.unwrap(), s);
    d.stop().unwrap();
}

#[test]
fn status_survives_a_restart() {
    let e = env();
    let d = e.start();
    submit(&d, "pp-1");
    approve(&d, &e.key, "pp-1");
    let t = Instant::now();
    while status(&d).plans[0].state != State::AwaitingReboot {
        assert!(t.elapsed() < PATIENCE, "run did not end");
        std::thread::sleep(Duration::from_millis(20));
    }
    let before = status(&d).plans;
    d.stop().unwrap();
    let d = e.start();
    assert_eq!(status(&d).plans, before, "read back from the state file");
    d.stop().unwrap();
}

#[test]
fn status_is_only_on_the_admin_socket() {
    let e = env();
    let d = e.start();
    let line = pezate_ipc::encode_request(&AdminRequest::Status {}).unwrap();
    for k in [Kind::Plan, Kind::Audit] {
        let out = raw(&d.socket(k), &line);
        let r: pezate_ipc::Response<serde_json::Value> = pezate_ipc::parse_response(&out).unwrap();
        assert!(!r.ok, "{k:?} answered an admin status");
        assert_eq!(r.error.unwrap().code, "bad_request");
    }
    d.stop().unwrap();
}

#[test]
fn production_socket_paths_are_the_shared_constants() {
    // The daemon binds runtime_dir/dir/file; main.rs sets runtime_dir to
    // pezate_ipc::RUNTIME_DIR. Clients (the CLI, the planner) default to the
    // same constants.
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        let bound = Path::new(pezate_ipc::RUNTIME_DIR)
            .join(k.dir())
            .join(k.file());
        assert_eq!(bound, Path::new(k.default_path()), "{k:?}");
    }
    assert_eq!(Kind::Admin.default_path(), pezate_ipc::ADMIN_SOCKET);
    assert_eq!(Kind::Plan.default_path(), pezate_ipc::PLAN_SOCKET);
    assert_eq!(Kind::Audit.default_path(), pezate_ipc::AUDIT_SOCKET);
}

/// `openat2_fallback` is shown once, last, when files were opened by the
/// component walk (`pezate_safe_open::fallback_used`), and never otherwise.
#[test]
fn openat2_fallback_is_shown_once() {
    use crate::dhost::with_fallback;
    use pezate_ipc::warning;
    assert_eq!(warning::OPENAT2_FALLBACK, pezate_safe_open::FALLBACK_CODE);
    assert_eq!(warning::ALL.last(), Some(&warning::OPENAT2_FALLBACK));
    assert!(with_fallback(&[], false).is_empty());
    assert_eq!(with_fallback(&[], true), [warning::OPENAT2_FALLBACK]);
    assert_eq!(
        with_fallback(&[warning::HOST_ID_CLONED], true),
        [warning::HOST_ID_CLONED, warning::OPENAT2_FALLBACK]
    );
    assert_eq!(
        with_fallback(&[warning::OPENAT2_FALLBACK], true),
        [warning::OPENAT2_FALLBACK]
    );
    assert!(with_fallback(&[warning::OPENAT2_FALLBACK], false).is_empty());
}

/// The executor's warnings without `openat2_fallback`, which depends on
/// the kernel the tests run on.
fn own_warnings(s: &StatusReply) -> Vec<String> {
    s.warnings
        .iter()
        .filter(|w| *w != pezate_ipc::warning::OPENAT2_FALLBACK)
        .cloned()
        .collect()
}

/// Send `submit` for a procedure with a snapshot step.
fn try_submit(d: &Daemon, id: &str) -> Result<pezate_ipc::Submitted, ErrorBody> {
    let p = Procedure {
        schema: plan::SCHEMA.into(),
        plan_id: id.into(),
        host_id: status(d).host_id,
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: INV.into(),
        steps: vec![
            Step::Snapshot {},
            Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: "openssl".into(),
                from: "3.0.13-1".into(),
                to: Some("3.0.13-1.1".into()),
                cves: vec![],
            }),
        ],
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    let bytes = plan::canonical(&p).unwrap();
    call(
        d,
        Kind::Plan,
        &PlanRequest::Submit {
            plan: String::from_utf8(bytes).unwrap(),
            planner_audit_head: HEAD.into(),
            scripts: vec![],
            config_sha256: None,
            planner_audit_genesis: None,
        },
    )
}

/// Snapper refusing the executor's user is in `status` from the
/// start, `submit` is refused before anyone approves, and nothing is
/// stored or taken; once allowed again, no restart is needed.
#[test]
fn snapshot_not_permitted_is_shown_from_the_start_and_hands_off_at_submit() {
    use pezate_ipc::warning::SNAPSHOT_NOT_PERMITTED;
    let e = env();
    let access = Arc::new(Mutex::new(Some("no_permissions")));
    let created = Arc::new(AtomicU32::new(0));
    let d = e.start_with(&access, &created);
    let s = status(&d);
    assert_eq!(s.snapshot_check.as_deref(), Some(SNAPSHOT_NOT_PERMITTED));
    assert_eq!(own_warnings(&s), [SNAPSHOT_NOT_PERMITTED]);

    // No restore point can be taken: a hand-off (stage 2), not pending.
    let got = try_submit(&d, "pp-1").unwrap();
    assert_eq!(got.stage, Some(pezate_ipc::Stage::HandOff));
    assert_eq!(
        got.reasons,
        [pezate_ipc::hand_off::RESTORE_POINT_UNAVAILABLE]
    );
    let s = status(&d);
    assert!(s.plans.is_empty(), "nothing pending: {:?}", s.plans);
    assert_eq!(s.hand_offs.len(), 1);
    assert_eq!(s.hand_offs[0].causes, [SNAPSHOT_NOT_PERMITTED]);
    assert_eq!(created.load(Ordering::SeqCst), 0, "read only");

    // Root adds pezate-exec to ALLOW_USERS: accepted, warning gone.
    *access.lock().unwrap() = None;
    try_submit(&d, "pp-2").unwrap();
    let s = status(&d);
    assert_eq!(s.plans.len(), 1);
    assert_eq!(s.snapshot_check, None);
    assert!(own_warnings(&s).is_empty(), "{:?}", s.warnings);

    // Removed again while the daemon runs: caught at the next submit.
    *access.lock().unwrap() = Some("no_permissions");
    assert_eq!(
        try_submit(&d, "pp-3").unwrap().stage,
        Some(pezate_ipc::Stage::HandOff)
    );
    let s = status(&d);
    assert_eq!(s.plans.len(), 1);
    assert_eq!(s.hand_offs.len(), 2);
    assert_eq!(s.snapshot_check.as_deref(), Some(SNAPSHOT_NOT_PERMITTED));
    assert_eq!(own_warnings(&s), [SNAPSHOT_NOT_PERMITTED]);
    assert_eq!(created.load(Ordering::SeqCst), 0, "read only");

    // The wire form is the one clients read, strictly.
    let line = pezate_ipc::encode_ok(&s).unwrap();
    let back: pezate_ipc::Response<ExecStatus> = pezate_ipc::parse_response(&line).unwrap();
    assert_eq!(back.result.unwrap(), s);
    d.stop().unwrap();
}

/// Snapper that cannot be asked does not stop the start and refuses
/// nothing; `status` gives its code without a warning.
#[test]
fn snapper_not_reachable_at_start_is_only_reported() {
    let e = env();
    let access = Arc::new(Mutex::new(Some("snapper_not_running")));
    let d = e.start_with(&access, &Arc::default());
    let s = status(&d);
    assert_eq!(s.snapshot_check.as_deref(), Some("snapper_not_running"));
    assert!(own_warnings(&s).is_empty(), "{:?}", s.warnings);
    try_submit(&d, "pp-1").unwrap();
    assert_eq!(status(&d).plans.len(), 1);
    d.stop().unwrap();
}

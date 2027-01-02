// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The helper reads a state file the executor's daemon really wrote: the
//! outer file made, written and made durable by `pezated_exec::audit::Audit`
//! (its own serializer, file name, mode and directory checks), read back by
//! `pezate_rollback::state::read` and `find`. The other tests of the
//! helper write the file themselves.
//!
//! The executor's inner state is given as JSON in the first two tests. In
//! the third, the executor itself (`pezate_exec::Executor::restore`, on a
//! host that does nothing) reads that JSON and saves its own state, with
//! its own private type and serializer; the daemon's audit binding writes
//! it, and the helper reads it. A real procedure reaching `done` needs a
//! signed approval and a host, which only that crate's own tests build.
//!
//! The helper's binary links none of these crates (`tests/linked_crates.rs`):
//! they are dev-dependencies, so the two sides are checked against each
//! other here.

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use pezate_exec::{Host, HostError};
use pezate_exec_host::state::StateFile;
use pezate_plan_model::{CheckStep, UnitAction};
use pezate_rollback::state::{self, Found};
use pezated_exec::audit::{Audit, SAVED_VERSION, STATE_NAME};
use pezated_exec::busy::Marker;

const PLAN: &str = "pp-20261122-0001";
const CREATED: &str = "2026-11-22T00:00:00Z";
const APPROVED: &str = "2026-11-22T01:00:00Z";
const HASH: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

/// A state (0700) and log (0750) directory, removed on drop.
struct Dir(PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl Dir {
    fn new(tag: &str) -> Dir {
        let root =
            std::env::temp_dir().join(format!("pezate-rollback-wire-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (d, mode) in [("state", 0o700), ("log", 0o750)] {
            std::fs::create_dir_all(root.join(d)).unwrap();
            std::fs::set_permissions(root.join(d), std::fs::Permissions::from_mode(mode)).unwrap();
        }
        Dir(root)
    }
}

/// The executor's inner state with one procedure in `state`, with its
/// snapshot, approval time, recorded default subvolume and approval.
fn inner(state: &str) -> String {
    serde_json::json!({
        "v": pezate_rollback_core::state::EXEC_STATE_VERSION,
        "plans": [{
            "proc": {
                "schema": "pezate-plan/1",
                "plan_id": PLAN,
                "host_id": "0123456789abcdef0123456789abcdef",
                "created_at": CREATED,
                "expires_at": "2026-11-23T00:00:00Z",
                "inventory_hash": HASH,
                "steps": [{"snapshot": {}}],
                "explain": "x",
            },
            "plan_hash": HASH,
            "state": state,
            "auditor": null,
            "issued": null,
            "stage1": [
                {"plan_id": PLAN, "approval_id": "0123456789abcdef0123456789abcdef"},
                [1, 2, 3],
            ],
            "stage2": null,
            "approved_seq": 1,
            "approved_at": APPROVED,
            "reason": null,
            "step": 1,
            "snapshot": "42",
            "default_subvol_id": 256,
            "default_subvol_path": "/@",
        }],
        "hand_offs": [],
        "used_ids": {},
        "seq": 1,
        "paused": false,
    })
    .to_string()
}

/// The same procedure in the form the executor's own type takes: a
/// tagged step and a whole stage-1 record. The helper reads only the
/// fields it needs, so [`inner`] is enough for it; the executor refuses
/// anything less than this.
fn inner_for_executor(state: &str) -> String {
    let mut v: serde_json::Value = serde_json::from_str(&inner(state)).unwrap();
    let e = &mut v["plans"][0];
    e["proc"]["steps"] = serde_json::json!([{"op": "snapshot"}]);
    e["stage1"][0] = serde_json::json!({
        "schema": "pezate-approval/2",
        "stage": 1,
        "approval_id": "0123456789abcdef0123456789abcdef",
        "host_id": "0123456789abcdef0123456789abcdef",
        "plan_id": PLAN,
        "plan_hash": HASH,
        "inventory_hash": HASH,
        "not_after": "2026-11-23T00:00:00Z",
        "audit_outcome": "pass",
        "restore_backend": "snapper",
    });
    v.to_string()
}

/// Open the daemon's audit binding in `d` (a first start), set the inner
/// state and commit: the daemon's own write of `state.json`.
fn daemon_writes(d: &Dir, exec: &str, marker: Marker) {
    let uid = pezated_exec::env::my_uid().unwrap();
    let file = StateFile::new(d.0.join("state"), STATE_NAME, uid).unwrap();
    let (mut audit, _) = Audit::open(file, &d.0.join("log"), uid, false).unwrap();
    audit.set_exec(exec.as_bytes(), marker).unwrap();
    audit.commit().unwrap();
}

#[test]
fn helper_wire_reads_a_state_the_daemon_wrote() {
    let d = Dir::new("done");
    daemon_writes(&d, &inner("done"), Marker::Idle);
    let uid = pezated_exec::env::my_uid().unwrap();
    let bytes = state::read(&d.0.join("state"), uid).unwrap();
    let saved: pezated_exec::audit::Saved = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(saved.v, SAVED_VERSION);
    match state::find(&bytes, PLAN) {
        Ok(Found::Ready {
            snapshot,
            not_before,
            default_subvol,
            approval_id,
        }) => {
            assert_eq!(snapshot.get(), 42);
            assert_eq!(Some(not_before), state::parse_utc(APPROVED));
            let rec = default_subvol.unwrap();
            assert_eq!((rec.id, rec.path.as_str()), (256, "@"));
            assert_eq!(
                approval_id.as_deref(),
                Some("0123456789abcdef0123456789abcdef")
            );
        }
        other => panic!("{other:?}"),
    }
}

/// The helper reads a state whose procedure holds the names of the
/// units failed at its baseline and their runs, what failed the check
/// `failed_units_increased` and the units failed again: it reads none of
/// them, and finds the procedure as before.
#[test]
fn helper_wire_reads_a_state_with_failed_unit_names() {
    let d = Dir::new("failed-names");
    let mut v: serde_json::Value = serde_json::from_str(&inner("done")).unwrap();
    v["plans"][0]["baseline"] = serde_json::json!({
        "units": [],
        "ports": [],
        "failed_units": 1,
        "failed_names": ["old.service"],
        "failed_names_truncated": true,
        "failed_runs": {"old.service": "00112233445566778899aabbccddeeff"},
        "profiles": [],
        "healthcheck": "sha256:settings",
    });
    v["plans"][0]["failed_units_new"] = serde_json::json!({
        "units": ["new.service"],
        "total": 1,
        "failed_before": 1,
        "failed_now": 1,
        "notice": "failed_units_names_truncated",
    });
    v["plans"][0]["failed_units_again"] = serde_json::json!({
        "units": ["old.service"],
        "total": 1,
    });
    daemon_writes(&d, &v.to_string(), Marker::Idle);
    let uid = pezated_exec::env::my_uid().unwrap();
    let bytes = state::read(&d.0.join("state"), uid).unwrap();
    match state::find(&bytes, PLAN) {
        Ok(Found::Ready { snapshot, .. }) => assert_eq!(snapshot.get(), 42),
        other => panic!("{other:?}"),
    }
}

#[test]
fn helper_wire_reads_a_rolled_back_state_the_daemon_wrote() {
    let d = Dir::new("awaiting");
    daemon_writes(
        &d,
        &inner("awaiting_reboot"),
        Marker::Busy(pezate_rollback_core::state::State::AwaitingReboot),
    );
    let uid = pezated_exec::env::my_uid().unwrap();
    let bytes = state::read(&d.0.join("state"), uid).unwrap();
    assert!(matches!(
        state::find(&bytes, PLAN),
        Ok(Found::AlreadyRolledBack)
    ));
}

/// A host that does nothing and keeps what the executor saves: enough for
/// `Executor::restore` of procedures that are all ended.
struct Keeper {
    saved: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
}

fn none<T>() -> Result<T, HostError> {
    Err(HostError { code: "not_here" })
}

impl Host for Keeper {
    fn now(&self) -> String {
        "2026-11-22T02:00:00Z".to_string()
    }
    fn random_id(&mut self) -> Result<String, HostError> {
        none()
    }
    fn packages(&self) -> Result<pezate_exec::Packages, HostError> {
        none()
    }
    fn resolve(&self, _: &[(String, String)]) -> Result<pezate_exec::Resolution, HostError> {
        none()
    }
    fn snapshot(&mut self) -> Result<String, HostError> {
        none()
    }
    fn apply(&mut self, _: &pezate_exec::Resolution) -> Result<(), HostError> {
        none()
    }
    fn package_manager_busy(&mut self) -> Result<bool, HostError> {
        none()
    }
    fn hold(&mut self, _: &str, _: bool) -> Result<(), HostError> {
        none()
    }
    fn unit(&mut self, _: UnitAction, _: &str) -> Result<(), HostError> {
        none()
    }
    fn file_info(&self, _: &str) -> Result<pezate_exec::FileInfo, HostError> {
        none()
    }
    fn file_writable(&self, _: &str) -> Result<bool, HostError> {
        none()
    }
    fn file_selinux_labelled(&self, _: &str) -> Result<bool, HostError> {
        none()
    }
    fn root_subvolume(&self) -> Result<pezate_exec::RootSubvolume, HostError> {
        none()
    }
    fn btrfs_present(&self) -> bool {
        false
    }
    fn write_file(&mut self, _: &str, _: Option<&str>, _: &str) -> Result<(), HostError> {
        none()
    }
    fn check(&mut self, _: &CheckStep) -> Result<(), HostError> {
        none()
    }
    fn package_units(&self, _: &str, _: Option<&str>) -> Result<Vec<String>, HostError> {
        none()
    }
    fn unit_status(&mut self, _: &str) -> Result<pezate_exec::UnitStatus, HostError> {
        none()
    }
    fn ephemeral_port_range(&self) -> (u16, u16) {
        (32768, 60999)
    }
    fn sleep(&mut self, _: u64) {}
    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
        none()
    }
    fn failed_units(&mut self) -> Result<u32, HostError> {
        none()
    }
    fn healthcheck_definitions(&mut self, _: &[String]) -> pezate_exec::Definitions {
        pezate_exec::Definitions {
            settings: none(),
            profiles: Vec::new(),
        }
    }
    fn rollback(&mut self, _: &str) -> Result<pezate_exec::Rollback, HostError> {
        none()
    }
    fn check_snapshot(&mut self, _: &str, _: &str) -> Result<(), HostError> {
        none()
    }
    fn same_subvolume_as_root(&self, _: &str) -> pezate_exec::Placement {
        pezate_exec::Placement::Missing
    }
    fn boot_id(&self) -> Result<String, HostError> {
        none()
    }
    fn snapshot_position(&mut self) -> Result<pezate_exec::SnapshotPosition, HostError> {
        none()
    }
    fn rollback_target(&mut self) -> Option<String> {
        None
    }
    fn persist(&mut self, state: &[u8]) -> Result<(), HostError> {
        *self.saved.borrow_mut() = state.to_vec();
        Ok(())
    }
}

/// The executor's own save of `exec`, as `restore` writes it at a start.
fn executor_saves(exec: &str) -> Vec<u8> {
    let saved = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let cfg = pezate_exec::Config {
        host_id: "0123456789abcdef0123456789abcdef".to_string(),
        format: pezate_pkgver::Format::Deb,
        signers: Vec::new(),
        second_signer: pezate_exec::SecondSigner::Same,
        max_pending: 1,
        file_allow: Vec::new(),
        unit_allow: Vec::new(),
        package_allow: Vec::new(),
        packages_all_security: false,
        healthcheck_allow: Vec::new(),
        rollback_mode: pezate_exec::RollbackMode::Auto,
        second_check_after: 30,
        defaults: pezate_exec::DefaultChecks::default(),
        restore_backend: pezate_exec::RestoreBackend::Snapper,
        protection_level: pezate_exec::Declaration::NotDeclared,
        custom_packages: pezate_exec::CustomPackages::Mark,
    };
    let host = Keeper {
        saved: saved.clone(),
    };
    let x = pezate_exec::Executor::restore(cfg, host, exec.as_bytes()).unwrap();
    assert_eq!(
        x.state(PLAN),
        Some(pezate_rollback_core::state::State::Done)
    );
    drop(x);
    let bytes = saved.borrow().clone();
    assert!(!bytes.is_empty(), "the executor saved nothing");
    bytes
}

#[test]
fn helper_wire_reads_an_inner_state_the_executor_wrote() {
    let exec = executor_saves(&inner_for_executor("done"));
    // The executor's own serializer, not the JSON above.
    let written: serde_json::Value = serde_json::from_slice(&exec).unwrap();
    assert_eq!(
        written["v"],
        pezate_rollback_core::state::EXEC_STATE_VERSION
    );
    assert_ne!(exec, inner_for_executor("done").as_bytes());
    let exec = String::from_utf8(exec).unwrap();
    let d = Dir::new("executor");
    daemon_writes(&d, &exec, Marker::Idle);
    let uid = pezate_rollback_host::accounts::my_uid().unwrap();
    let bytes = state::read(&d.0.join("state"), uid).unwrap();
    match state::find(&bytes, PLAN) {
        Ok(Found::Ready {
            snapshot,
            not_before,
            default_subvol,
            approval_id,
        }) => {
            assert_eq!(snapshot.get(), 42);
            assert_eq!(Some(not_before), state::parse_utc(APPROVED));
            let rec = default_subvol.unwrap();
            assert_eq!((rec.id, rec.path.as_str()), (256, "@"));
            assert_eq!(
                approval_id.as_deref(),
                Some("0123456789abcdef0123456789abcdef")
            );
        }
        other => panic!("{other:?}"),
    }
}

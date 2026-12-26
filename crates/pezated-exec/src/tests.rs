// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use pezate_exec::{Change, FileInfo, Host, HostError, Packages, Resolution, Rollback, Shown};
use pezate_ipc::{AdminRequest, AuditRequest, ErrorBody, PlanRequest, State};
use pezate_plan_model::{
    self as plan, CheckStep, PackageAction, PackageStep, Procedure, Step, UnitAction,
};
use serde_json::Value;
use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};

use crate::audit::{Saved, FIRST_LOG, STATE_NAME};
use crate::dhost::{Inner, StatusReply};
use crate::server::{Kind, Options, Policy, SocketSpec};
use crate::view::Listed;
use crate::{start, Daemon};

const INV: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub(crate) const HEAD: &str =
    "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// How long a test waits for something the daemon does on its own threads
/// (a run, an answer). Waits end as soon as the condition holds, so this is
/// only reached on a real hang; it is long because a loaded machine (a CI
/// runner, the whole workspace tested in parallel) can make a run that
/// normally takes milliseconds take tens of seconds.
pub(crate) const PATIENCE: Duration = Duration::from_secs(60);

/// How long [`raw`] waits for the daemon's answer. A request through the
/// core is answered only after the core has written the log and the state
/// (each with an fsync), which a loaded disk can stall for longer than
/// [`PATIENCE`]. This is longer than the daemon's own limits in [`env`]
/// (`core_wait`, `io_timeout` and `request_deadline`, each twice
/// [`PATIENCE`]), so a slow machine gets the daemon's answer, not a client
/// read timeout. A read ends as soon as the daemon answers or closes, so the
/// normal case is no slower.
const ANSWER_PATIENCE: Duration = Duration::from_secs(3 * 60);

/// How often an idle daemon in these tests looks at the (fake) clock while
/// a procedure waits for its second health check.
pub(crate) const VERIFY_POLL: Duration = Duration::from_millis(20);

// ---------------------------------------------------------------- fake host

#[derive(Default)]
pub(crate) struct Seen {
    pub(crate) log: Vec<String>,
    /// Given once to the next check, as a unit_inactive check that
    /// passed with marks.
    pub(crate) check_report: Option<pezate_exec_host::host::CheckReport>,
    /// Unit steps pass (else `not_implemented`), and a stop's unit was
    /// seen to end as this says (taken once).
    pub(crate) units_pass: bool,
    pub(crate) stop_end: Option<pezate_exec_host::systemd_actions::StopEnd>,
    /// The subvolume mounted as `/` (ID, path); `None`: ID 256, `/@`.
    pub(crate) root: Option<(u64, &'static str)>,
    active: usize,
    max_active: usize,
    /// Directories in the root subvolume; all others are separate.
    inside: Vec<PathBuf>,
    /// Directories that cannot be measured.
    unmeasured: Vec<PathBuf>,
    /// Directories the executor's sandbox hides
    /// ([`pezate_exec::SANDBOX_HIDDEN`]).
    hidden: Vec<PathBuf>,
    /// Directories the placement rule refuses, with its detail
    /// ([`pezate_exec::Host::placement_rule`]); all others pass.
    pub(crate) rule: Vec<(PathBuf, &'static str)>,
    /// The boot (the boot id is made from it).
    pub(crate) boot: u32,
    /// The boot id cannot be read.
    pub(crate) no_boot_id: bool,
    /// The default and booted snapshots; `None` fails the read.
    pub(crate) position: Option<pezate_exec::SnapshotPosition>,
    /// Seconds the fake clock is ahead of [`CLOCK`].
    pub(crate) clock: i64,
    /// Checks run, and whether they fail.
    pub(crate) checks: usize,
    pub(crate) check_fails: bool,
    /// The code of a failing check (default `check_failed`, a verdict).
    pub(crate) check_code: Option<&'static str>,
    /// With a [`Sim`], let `apply` work (so that a check fails instead).
    pub(crate) sim_apply_ok: bool,
    /// Port 443 no longer listens (the default checks then settle).
    pub(crate) ports_closed: bool,
    /// `apply` sets [`Seen::ports_closed`].
    pub(crate) close_ports_on_apply: bool,
    /// Calls of `sleep` (the default checks' settle wait).
    pub(crate) sleeps: usize,
    /// When set, `sleep` blocks until it is released.
    pub(crate) settle_hold: Option<Arc<Hold>>,
    /// The recorded snapshot is gone ([`Host::check_snapshot`] fails).
    pub(crate) snapshot_gone: bool,
    /// What the next apply reports ([`Inner::take_apply_report`]).
    pub(crate) apply_report: Option<pezate_exec_host::pk_apply::ApplyReport>,
    /// A failed apply leaves a package manager at work, for good.
    pub(crate) busy_after_failed_apply: bool,
    /// A package manager is at work now.
    pub(crate) busy: bool,
    /// The fake systemd the next rollback uses from then on, in place of
    /// the one the daemon started with (taken once).
    pub(crate) next_sim: Option<Sim>,
    /// The active services and their `ActiveEnterTimestampMonotonic`;
    /// `None`: the host cannot tell (the trait's default).
    pub(crate) unit_times: Option<Vec<(String, u64)>>,
    /// Services that something outside the procedure restarts during a
    /// successful apply (their timestamp moves on).
    pub(crate) restart_on_apply: Vec<String>,
    /// What gate 1 reads of the boot configuration; `None`: eligible.
    pub(crate) boot_finding: Option<pezate_exec::BootFinding>,
    /// The boot class of each package ([`Host::package_boot_class`]).
    pub(crate) boot_class: Vec<(String, &'static str)>,
    /// What [`Host::boot_inventory`] answers; `None`: not taken (the
    /// trait's default).
    pub(crate) boot_inv: Option<String>,
    /// [`pezate_exec::BootInventory::partial`] of a look that
    /// [`Seen::boot_inv`] answers.
    pub(crate) boot_inv_partial: bool,
    /// `apply` clears [`Seen::boot_inv`]: the look at the end of the
    /// steps cannot be taken.
    pub(crate) boot_inv_lost_on_apply: bool,
    /// The `UnitFileState` of both timers of `check`; `None`: `enabled`.
    pub(crate) timer_state: Option<&'static str>,
    /// The units `check` started, in order.
    pub(crate) fixed_started: Vec<&'static str>,
    /// When set, resolving fails with `target_not_available`, and the
    /// host says these upgrades have no candidate
    /// ([`Host::targets_not_available`]).
    pub(crate) no_target: Option<Vec<usize>>,
}

/// Holds the fake's `sleep` (the core thread in a settle wait) until
/// released, and says when it got there.
#[derive(Default)]
pub(crate) struct Hold {
    /// (entered, released)
    state: Mutex<(bool, bool)>,
    cv: Condvar,
}

impl Hold {
    fn hold(&self) {
        let mut s = self.state.lock().unwrap();
        s.0 = true;
        self.cv.notify_all();
        while !s.1 {
            s = self.cv.wait(s).unwrap();
        }
    }
    /// Wait until the core thread is held.
    pub(crate) fn wait_entered(&self) {
        let t = Instant::now();
        let mut s = self.state.lock().unwrap();
        while !s.0 {
            assert!(t.elapsed() < PATIENCE, "timed out: settle wait entered");
            s = self
                .cv
                .wait_timeout(s, Duration::from_millis(100))
                .unwrap()
                .0;
        }
    }
    /// Let every wait, now and later, go on.
    pub(crate) fn release(&self) {
        self.state.lock().unwrap().1 = true;
        self.cv.notify_all();
    }
}

/// The fake clock at its start.
pub(crate) const CLOCK: &str = "2026-11-21T04:00:00Z";

/// Holds `apply` until released, and says when it got there.
#[derive(Default)]
struct Gate {
    entered: Mutex<bool>,
    released: Mutex<bool>,
    cv: Condvar,
}

pub(crate) struct Fake {
    ids: u32,
    installed: Vec<(String, String)>,
    seen: Arc<Mutex<Seen>>,
    gate: Option<Arc<Gate>>,
    /// When set, `apply` fails and rollback runs the executor's real
    /// rollback logic against a fake systemd writing this result.
    sim: Option<Sim>,
    plan: Option<String>,
    report: Option<crate::rollback::Report>,
    last_target: Option<u32>,
    last_target_id: Option<u64>,
    last_left_behind: (Option<Vec<u32>>, Option<&'static str>),
}

/// A fake systemd for the rollback helper: the job's end and the result
/// file the helper would write (none when `code` is empty: it writes
/// nothing).
#[derive(Clone)]
pub(crate) struct Sim {
    place: crate::rollback::ResultPlace,
    end: pezate_exec_host::systemd_actions::JobResult,
    code: &'static str,
    /// The new default the helper records.
    new_default: Option<u32>,
    /// Its subvolume ID.
    new_default_id: Option<u64>,
    /// What the helper records as left after a failed switch.
    pub(crate) left_behind: Option<Vec<u32>>,
}

struct SimStarter<'a> {
    sim: &'a Sim,
    seen: &'a Arc<Mutex<Seen>>,
    plan: &'a str,
}

impl crate::rollback::Starter for SimStarter<'_> {
    fn start(
        &mut self,
        unit: &pezate_exec_host::systemd_actions::RollbackUnit,
    ) -> Result<pezate_exec_host::systemd_actions::JobResult, pezate_exec_host::systemd::SystemdError>
    {
        self.seen
            .lock()
            .unwrap()
            .log
            .push(format!("start {}", unit.as_str()));
        if self.sim.code.is_empty() {
            // The helper stopped before writing any result.
            return Ok(self.sim.end);
        }
        let rec = crate::rollback::ResultRecord {
            v: crate::rollback::RESULT_VERSION,
            plan_id: self.plan.to_string(),
            code: self.sim.code.to_string(),
            snapshot: Some(42),
            at: "2026-11-21T04:00:00Z".into(),
            exit_status: None,
            output_hash: Some(HEAD.into()),
            new_default: self.sim.new_default,
            new_default_id: self.sim.new_default_id,
            boot_before: None,
            boot_now: None,
            boot_changed: Vec::new(),
            boot_entries: None,
            boot_detail: None,
            tombstone_unwritten: None,
            left_behind: self.sim.left_behind.clone(),
            left_behind_unread: None,
        };
        let f = self
            .sim
            .place
            .dir
            .join(crate::rollback::file_name(self.plan));
        std::fs::write(&f, serde_json::to_vec(&rec).unwrap()).unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        Ok(self.sim.end)
    }
}

impl Fake {
    pub(crate) fn new(seen: Arc<Mutex<Seen>>) -> Fake {
        Fake {
            ids: 0,
            installed: [
                ("openssl".to_string(), "3.0.13-1".to_string()),
                ("zlib1g".to_string(), "1.2.13-1".to_string()),
            ]
            .into_iter()
            .chain((0..POOL).map(|n| (pkg(n), "1.2.13-1".to_string())))
            .collect(),
            seen,
            gate: None,
            sim: None,
            plan: None,
            report: None,
            last_target: None,
            last_target_id: None,
            last_left_behind: (None, None),
        }
    }
    fn version(&self, name: &str) -> Option<String> {
        self.installed
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    }
}

impl Inner for Fake {
    fn set_plan(&mut self, plan_id: Option<&str>) {
        self.plan = plan_id.map(str::to_string);
    }
    fn take_rollback_report(&mut self) -> Option<crate::rollback::Report> {
        self.report.take()
    }
    fn take_apply_report(&mut self) -> Option<pezate_exec_host::pk_apply::ApplyReport> {
        self.seen.lock().unwrap().apply_report.take()
    }
    fn take_check_report(&mut self) -> Option<pezate_exec_host::host::CheckReport> {
        self.seen.lock().unwrap().check_report.take()
    }
    fn take_stop_end(&mut self) -> Option<pezate_exec_host::systemd_actions::StopEnd> {
        self.seen.lock().unwrap().stop_end.take()
    }
    fn fixed_timer_state(
        &mut self,
        _unit: pezate_exec_host::systemd_actions::FixedUnit,
    ) -> Result<String, pezate_exec_host::systemd::SystemdError> {
        Ok(self
            .seen
            .lock()
            .unwrap()
            .timer_state
            .unwrap_or("enabled")
            .to_string())
    }
    fn start_fixed(
        &mut self,
        unit: pezate_exec_host::systemd_actions::FixedUnit,
    ) -> Result<
        pezate_exec_host::systemd_actions::FixedStart,
        pezate_exec_host::systemd::SystemdError,
    > {
        self.seen.lock().unwrap().fixed_started.push(unit.as_str());
        Ok(pezate_exec_host::systemd_actions::FixedStart::Done)
    }
}

impl Host for Fake {
    fn file_writable(&self, _path: &str) -> Result<bool, HostError> {
        Ok(true)
    }
    fn file_selinux_labelled(&self, _path: &str) -> Result<bool, HostError> {
        Ok(false)
    }
    fn root_subvolume(&self) -> Result<pezate_exec::RootSubvolume, HostError> {
        let (id, path) = self.seen.lock().unwrap().root.unwrap_or((256, "/@"));
        pezate_exec::RootSubvolume::new(id, path).ok_or(HostError { code: "bad_fake" })
    }
    fn btrfs_present(&self) -> bool {
        true
    }
    fn boot_config(&self) -> Result<(), pezate_exec::BootFinding> {
        self.seen.lock().unwrap().boot_finding.map_or(Ok(()), Err)
    }
    fn package_boot_class(
        &self,
        name: &str,
        _arch: Option<&str>,
    ) -> Result<Option<&'static str>, HostError> {
        let s = self.seen.lock().unwrap();
        Ok(s.boot_class
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, c)| *c))
    }
    fn boot_inventory(&self) -> Result<pezate_exec::BootInventory, HostError> {
        let s = self.seen.lock().unwrap();
        let summary = s.boot_inv.clone().ok_or(HostError {
            code: "boot_inventory_not_taken",
        })?;
        Ok(pezate_exec::BootInventory {
            summary,
            partial: s.boot_inv_partial,
        })
    }
    fn running_kernel(&self) -> Result<pezate_exec::RunningKernel, HostError> {
        Ok(pezate_exec::RunningKernel {
            release: "6.8.0-49-generic".into(),
            modules: true,
        })
    }
    fn now(&self) -> String {
        let base = pezate_ipc::utc::parse(CLOCK).unwrap();
        pezate_ipc::utc::format(base + self.seen.lock().unwrap().clock)
    }
    fn random_id(&mut self) -> Result<String, HostError> {
        self.ids += 1;
        Ok(format!("{:032x}", self.ids + 1000))
    }
    fn packages(&self) -> Result<Packages, HostError> {
        Ok(Packages {
            inventory_hash: INV.into(),
            installed: self.installed.iter().cloned().collect(),
            ambiguous: vec![],
            held: vec![],
            partway: Default::default(),
        })
    }
    fn targets_not_available(&self) -> Vec<usize> {
        self.seen
            .lock()
            .unwrap()
            .no_target
            .clone()
            .unwrap_or_default()
    }
    fn resolve(&self, ups: &[(String, String)]) -> Result<Resolution, HostError> {
        if self.seen.lock().unwrap().no_target.is_some() {
            return Err(HostError {
                code: "target_not_available",
            });
        }
        Ok(Resolution {
            changes: ups
                .iter()
                .map(|(n, to)| Change {
                    name: n.clone(),
                    arch: "amd64".into(),
                    from: self.version(n),
                    to: Some(to.clone()),
                    origin: None,
                    files: None,
                })
                .collect(),
            pins_by_pattern: false,
        })
    }
    fn snapshot(&mut self) -> Result<String, HostError> {
        Ok("42".into())
    }
    fn apply(&mut self, res: &Resolution) -> Result<(), HostError> {
        if self.sim.is_some() && !self.seen.lock().unwrap().sim_apply_ok {
            let mut s = self.seen.lock().unwrap();
            s.log.push("apply failed".into());
            s.busy = s.busy_after_failed_apply;
            return Err(HostError {
                code: "fake_failure",
            });
        }
        {
            let mut s = self.seen.lock().unwrap();
            s.active += 1;
            s.max_active = s.max_active.max(s.active);
        }
        if let Some(g) = &self.gate {
            *g.entered.lock().unwrap() = true;
            g.cv.notify_all();
            let mut r = g.released.lock().unwrap();
            while !*r {
                r = g.cv.wait(r).unwrap();
            }
        }
        std::thread::sleep(Duration::from_millis(50));
        let names: Vec<String> = res.changes.iter().map(|c| c.name.clone()).collect();
        for c in &res.changes {
            if let Some(to) = &c.to {
                self.installed.retain(|(n, _)| n != &c.name);
                self.installed.push((c.name.clone(), to.clone()));
            }
        }
        let mut s = self.seen.lock().unwrap();
        s.log.push(format!("apply {}", names.join(",")));
        s.active -= 1;
        if s.close_ports_on_apply {
            s.ports_closed = true;
        }
        if s.boot_inv_lost_on_apply {
            s.boot_inv = None;
        }
        let restarted = s.restart_on_apply.clone();
        if let Some(times) = s.unit_times.as_mut() {
            for (name, at) in times.iter_mut() {
                if restarted.contains(name) {
                    *at += 1_000_000;
                }
            }
        }
        Ok(())
    }
    fn package_manager_busy(&mut self) -> Result<bool, HostError> {
        Ok(self.seen.lock().unwrap().busy)
    }
    fn dpkg_interrupted(&self) -> Result<u32, HostError> {
        Ok(0)
    }
    fn hold(&mut self, _: &str, _: bool) -> Result<(), HostError> {
        Err(HostError {
            code: "not_implemented",
        })
    }
    fn unit(&mut self, action: UnitAction, name: &str) -> Result<(), HostError> {
        let mut seen = self.seen.lock().unwrap();
        if !seen.units_pass {
            return Err(HostError {
                code: "not_implemented",
            });
        }
        seen.log.push(format!("unit {action:?} {name}"));
        Ok(())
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
        let mut seen = self.seen.lock().unwrap();
        seen.checks += 1;
        seen.log.push("check".into());
        if seen.check_fails {
            return Err(HostError {
                code: seen.check_code.unwrap_or("check_failed"),
            });
        }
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
    fn sleep(&mut self, secs: u64) {
        let hold = {
            let mut s = self.seen.lock().unwrap();
            s.sleeps += 1;
            s.clock += i64::try_from(secs).unwrap();
            s.settle_hold.clone()
        };
        if let Some(h) = hold {
            h.hold();
        }
    }
    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
        if self.seen.lock().unwrap().ports_closed {
            return Ok(vec![22]);
        }
        Ok(vec![443, 22])
    }
    fn failed_units(&mut self) -> Result<u32, HostError> {
        Ok(0)
    }
    fn active_service_timestamps(
        &mut self,
        max: usize,
    ) -> Result<Option<Vec<(String, u64)>>, HostError> {
        let s = self.seen.lock().unwrap();
        match &s.unit_times {
            None => Err(HostError {
                code: pezate_exec::UNIT_TIMESTAMPS_UNSUPPORTED,
            }),
            Some(t) if t.len() > max => Ok(None),
            Some(t) => Ok(Some(t.clone())),
        }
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
    fn rollback(&mut self, snap: &str) -> Result<Rollback, HostError> {
        self.seen
            .lock()
            .unwrap()
            .log
            .push(format!("rollback {snap}"));
        if let Some(next) = self.seen.lock().unwrap().next_sim.take() {
            self.sim = Some(next);
        }
        let Some(sim) = self.sim.clone() else {
            return Err(HostError {
                code: "not_implemented",
            });
        };
        let plan = self.plan.clone().unwrap_or_default();
        let mut starter = SimStarter {
            sim: &sim,
            seen: &self.seen,
            plan: &plan,
        };
        let r = crate::rollback::run(
            &mut starter,
            &sim.place,
            &plan,
            snap,
            "2026-11-21T04:00:00Z",
        );
        let answer = r.answer();
        self.last_target = r.new_default.filter(|_| r.rolled_back());
        self.last_target_id = r.new_default_id.filter(|_| r.rolled_back());
        self.last_left_behind = if r.code == crate::rollback::OUTCOME_UNKNOWN {
            (r.left_behind.clone(), r.left_behind_unread)
        } else {
            (None, None)
        };
        self.report = Some(r);
        answer
    }
    fn same_subvolume_as_root(&self, path: &str) -> pezate_exec::Placement {
        let s = self.seen.lock().unwrap();
        let p = Path::new(path);
        if s.unmeasured.iter().any(|d| d == p) {
            pezate_exec::Placement::Unknown("fake")
        } else if s.hidden.iter().any(|d| d == p) {
            pezate_exec::Placement::Unknown(pezate_exec::SANDBOX_HIDDEN)
        } else if s.inside.iter().any(|d| d == p) {
            pezate_exec::Placement::InsideRoot
        } else {
            pezate_exec::Placement::Separate
        }
    }
    fn placement_rule(&self, path: &str) -> Result<(), &'static str> {
        let s = self.seen.lock().unwrap();
        match s.rule.iter().find(|(d, _)| d == Path::new(path)) {
            Some((_, why)) => Err(why),
            None => Ok(()),
        }
    }
    fn boot_id(&self) -> Result<String, HostError> {
        let s = self.seen.lock().unwrap();
        if s.no_boot_id {
            return Err(HostError { code: "no_boot_id" });
        }
        Ok(format!("boot-{}", s.boot))
    }
    fn snapshot_position(&mut self) -> Result<pezate_exec::SnapshotPosition, HostError> {
        self.seen.lock().unwrap().position.clone().ok_or(HostError {
            code: "position_unreadable",
        })
    }
    fn check_snapshot(&mut self, plan_id: &str, snap: &str) -> Result<(), HostError> {
        let s = self.seen.lock().unwrap();
        if s.snapshot_gone || snap != "42" || plan_id.is_empty() {
            return Err(HostError {
                code: "snapshot_not_found",
            });
        }
        Ok(())
    }
    fn rollback_target(&mut self) -> Option<String> {
        self.last_target.map(|n| n.to_string())
    }
    fn rollback_target_id(&mut self) -> Option<u64> {
        self.last_target_id
    }
    fn rollback_left_behind(&mut self) -> (Option<Vec<u32>>, Option<&'static str>) {
        self.last_left_behind.clone()
    }
    fn persist(&mut self, _: &[u8]) -> Result<(), HostError> {
        panic!("the daemon's host writes the state, not the inner host");
    }
}

// ---------------------------------------------------------------- keys

pub(crate) struct Key(PrivateKey);

impl Key {
    pub(crate) fn new(seed: u8) -> Key {
        Key(PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32])))
    }
    pub(crate) fn public(&self) -> String {
        format!("{}\n", self.0.public_key().to_openssh().unwrap())
    }
    pub(crate) fn sign(&self, msg: &[u8]) -> String {
        self.0
            .sign(pezate_approval::NAMESPACE, HashAlg::Sha512, msg)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
    }
    /// A signature in the keep namespace.
    pub(crate) fn sign_keep(&self, msg: &[u8]) -> String {
        self.0
            .sign(pezate_approval::KEEP_NAMESPACE, HashAlg::Sha512, msg)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
    }
    /// A signature in the manual rollback namespace.
    pub(crate) fn sign_rollback(&self, msg: &[u8]) -> String {
        self.0
            .sign(pezate_approval::ROLLBACK_NAMESPACE, HashAlg::Sha512, msg)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
    }
    /// A signature in the automatic-approval policy namespace.
    pub(crate) fn sign_policy(&self, msg: &[u8]) -> String {
        self.0
            .sign(pezate_approval::POLICY_NAMESPACE, HashAlg::Sha512, msg)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
    }
    /// The key's SHA-256 fingerprint.
    pub(crate) fn fingerprint(&self) -> String {
        self.0.public_key().fingerprint(HashAlg::Sha256).to_string()
    }
}

// ---------------------------------------------------------------- env

pub(crate) fn me() -> (u32, u32) {
    (crate::env::my_uid().unwrap(), crate::env::my_gid().unwrap())
}

/// The `[host]` table of the fixtures' configuration: pezate applies only
/// on hosts declared PL0 or PL1. Then the `[allow]` table with the
/// packages the fixtures' procedures upgrade ([`ALLOW_PACKAGES`]).
pub(crate) const HOST_PL1: &str = concat!(
    "[host]\nprotection_level = \"PL1\"\n",
    "[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"",
    ", \"pkg-00\", \"pkg-01\", \"pkg-02\", \"pkg-03\", \"pkg-04\", \"pkg-05\"",
    ", \"pkg-06\", \"pkg-07\", \"pkg-08\", \"pkg-09\", \"pkg-10\", \"pkg-11\"",
    ", \"pkg-12\", \"pkg-13\", \"pkg-14\", \"pkg-15\", \"pkg-16\", \"pkg-17\"",
    ", \"pkg-18\", \"pkg-19\", \"pkg-20\", \"pkg-21\", \"pkg-22\", \"pkg-23\"",
    ", \"pkg-24\", \"pkg-25\", \"pkg-26\", \"pkg-27\", \"pkg-28\", \"pkg-29\"",
    ", \"pkg-30\", \"pkg-31\", \"pkg-32\", \"pkg-33\", \"pkg-34\", \"pkg-35\"",
    "]\n",
);

/// The fixtures' `allow.packages` line, the end of [`HOST_PL1`].
/// After the three packages with a name come [`POOL`] more, `pkg-00` to
/// `pkg-35` ([`pkg`]), for the tests in which several procedures wait or
/// are approved at once: a newer procedure for the same package replaces
/// the waiting one, or is refused.
pub(crate) const ALLOW_PACKAGES: &str = concat!(
    "packages = [\"openssl\", \"zlib1g\", \"libfoo\"",
    ", \"pkg-00\", \"pkg-01\", \"pkg-02\", \"pkg-03\", \"pkg-04\", \"pkg-05\"",
    ", \"pkg-06\", \"pkg-07\", \"pkg-08\", \"pkg-09\", \"pkg-10\", \"pkg-11\"",
    ", \"pkg-12\", \"pkg-13\", \"pkg-14\", \"pkg-15\", \"pkg-16\", \"pkg-17\"",
    ", \"pkg-18\", \"pkg-19\", \"pkg-20\", \"pkg-21\", \"pkg-22\", \"pkg-23\"",
    ", \"pkg-24\", \"pkg-25\", \"pkg-26\", \"pkg-27\", \"pkg-28\", \"pkg-29\"",
    ", \"pkg-30\", \"pkg-31\", \"pkg-32\", \"pkg-33\", \"pkg-34\", \"pkg-35\"",
    "]\n",
);

/// How many packages [`pkg`] names.
pub(crate) const POOL: usize = 36;

/// The `n`th package of the pool, allowed and installed at the version
/// [`procedure`] records for a package other than openssl.
pub(crate) fn pkg(n: usize) -> String {
    assert!(n < POOL);
    format!("pkg-{n:02}")
}

/// [`HOST_PL1`] followed by `bytes`. When `bytes` has an `[allow]` table
/// of its own, the fixtures' package line goes into that table instead
/// (a table is written only once).
pub(crate) fn with_host_pl1(bytes: &[u8]) -> Vec<u8> {
    let text = std::str::from_utf8(bytes).unwrap();
    let Some(at) = text.find("[allow]\n") else {
        return format!("{HOST_PL1}{text}").into_bytes();
    };
    let head = HOST_PL1
        .strip_suffix(&format!("[allow]\n{ALLOW_PACKAGES}"))
        .unwrap();
    let cut = at + "[allow]\n".len();
    format!("{head}{}{ALLOW_PACKAGES}{}", &text[..cut], &text[cut..]).into_bytes()
}

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn mkdir(p: &Path, mode: u32) {
    std::fs::create_dir_all(p).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

static APPLIED_TMP: AtomicU32 = AtomicU32::new(0);

/// Write `dir/polkit-applied` as `pezate-config-apply` would after
/// generating the rules from the configuration `config` (mode 0644).
///
/// Atomically, as `pezate-config-apply` does: a temporary name in the same
/// directory, given its mode, then renamed over the record. A running
/// daemon rechecks the record on its own; a plain write would let it read
/// an empty or partly written file (`bad_polkit_applied`), or one not yet
/// given its mode, and log a check the real system never causes.
pub(crate) fn write_polkit_applied(dir: &Path, config: &[u8]) {
    let cfg = pezate_config::parse(config).unwrap();
    let rec = pezate_config::applied::PolkitApplied {
        template_version: pezate_config::applied::TEMPLATE_VERSION,
        rules_input_sha256: pezate_config::applied::rules_input_sha256(&cfg).unwrap(),
        config_input_sha256: pezate_config::applied::config_input_sha256(&cfg).unwrap(),
        rules_sha256: HEAD.into(),
        applied_at: 1_795_000_000,
        rules_dir_owner: None,
    };
    let f = dir.join(pezate_config::applied::APPLIED_NAME);
    let n = APPLIED_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!(
        ".{}.tmp-{}-{n}",
        pezate_config::applied::APPLIED_NAME,
        std::process::id()
    ));
    std::fs::write(&tmp, rec.render()).unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::rename(&tmp, &f).unwrap();
}

pub(crate) struct Env {
    pub(crate) root: PathBuf,
    pub(crate) run: PathBuf,
    pub(crate) opts: Options,
    pub(crate) key: Key,
    pub(crate) seen: Arc<Mutex<Seen>>,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
        let _ = std::fs::remove_dir_all(&self.run);
    }
}

fn allow_me() -> SocketSpec {
    let (uid, gid) = me();
    SocketSpec {
        dir_group: gid,
        mode: 0o660,
        policy: Policy {
            uids: vec![uid],
            any: false,
            deny_uids: vec![],
        },
    }
}

pub(crate) fn env(tag: &str) -> Env {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let id = format!("{}-{n}", std::process::id());
    let root = std::env::temp_dir().join(format!("pezated-{tag}-{id}"));
    let _ = std::fs::remove_dir_all(&root);
    // Socket paths must fit in sun_path (108 bytes), so the runtime
    // directory is short; everything else is under the temp directory.
    let run = PathBuf::from(format!("/tmp/claude-{}/pzd-{id}", me().0));
    let _ = std::fs::remove_dir_all(&run);
    let key = Key::new(7);
    mkdir(&root.join("etc/signers.d"), 0o755);
    mkdir(&root.join("etc"), 0o755);
    // The fixtures apply procedures: a host declared PL1.
    std::fs::write(root.join("etc/pezate.toml"), HOST_PL1).unwrap();
    std::fs::set_permissions(
        root.join("etc/pezate.toml"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    write_polkit_applied(&root.join("etc"), HOST_PL1.as_bytes());
    std::fs::write(root.join("etc/signers.d/k0.pub"), key.public()).unwrap();
    std::fs::set_permissions(
        root.join("etc/signers.d/k0.pub"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    mkdir(&root.join("state"), 0o700);
    mkdir(&root.join("log"), 0o750);
    mkdir(&root.join("notify"), 0o750);
    mkdir(&run, 0o755);
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        mkdir(&run.join(k.dir()), 0o2750);
    }
    let (uid, _) = me();
    let opts = Options {
        config_dir: root.join("etc"),
        config_name: "pezate.toml".into(),
        config_owner: uid,
        config_group: me().1,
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
        plan: allow_me(),
        admin: allow_me(),
        audit: allow_me(),
        format: pezate_pkgver::Format::Deb,
        max_pending: 32,
        request_deadline: 2 * PATIENCE,
        // Longer than any client's wait, so that a test never sees the
        // daemon's own timeouts (`busy`, a dropped read) because the
        // machine is slow, only its answers.
        io_timeout: 2 * PATIENCE,
        core_wait: 2 * PATIENCE,
        journal: false,
        // Tests that need the idle recheck set it short.
        rules_recheck: PATIENCE,
        verify_poll: VERIFY_POLL,
        placement_probe: None,
        auto_gate: None,
        data_judge: None,
        log_space: None,
        log_space_every: Duration::ZERO,
    };
    Env {
        root,
        run,
        opts,
        key,
        seen: Arc::new(Mutex::new(Seen {
            // After a switch: snapper's new copy is the default.
            position: Some(pezate_exec::SnapshotPosition {
                default: Some("43".into()),
                booted: Some("41".into()),
            }),
            ..Seen::default()
        })),
    }
}

impl Env {
    fn start_with(&self, gate: Option<Arc<Gate>>) -> Result<Daemon, crate::StartError> {
        let seen = self.seen.clone();
        start(self.opts.clone(), move |_, _| {
            let mut f = Fake::new(seen);
            f.gate = gate;
            Ok(f)
        })
    }
    pub(crate) fn start(&self) -> Daemon {
        self.start_with(None).unwrap()
    }
    /// [`Env::start`], keeping a refusal.
    pub(crate) fn try_start(&self) -> Result<Daemon, crate::StartError> {
        self.start_with(None)
    }
    pub(crate) fn start_sim(&self, sim: Sim) -> Daemon {
        let seen = self.seen.clone();
        start(self.opts.clone(), move |_, _| {
            let mut f = Fake::new(seen);
            f.sim = Some(sim);
            Ok(f)
        })
        .unwrap()
    }
    /// A result directory as systemd-tmpfiles makes it (owned by this process,
    /// standing in for root).
    pub(crate) fn sim(
        &self,
        end: pezate_exec_host::systemd_actions::JobResult,
        code: &'static str,
    ) -> Sim {
        use std::os::unix::fs::MetadataExt;
        let dir = self.root.join("rollback");
        mkdir(&dir, 0o750);
        let md = std::fs::metadata(&dir).unwrap();
        Sim {
            place: crate::rollback::ResultPlace {
                dir,
                owner: md.uid(),
                group: md.gid(),
            },
            end,
            code,
            new_default: Some(43),
            new_default_id: Some(301),
            left_behind: None,
        }
    }
    pub(crate) fn log_path(&self) -> PathBuf {
        self.root.join("log").join(FIRST_LOG)
    }
    pub(crate) fn state_path(&self) -> PathBuf {
        self.root.join("state").join(STATE_NAME)
    }
    pub(crate) fn saved(&self) -> Saved {
        serde_json::from_slice(&std::fs::read(self.state_path()).unwrap()).unwrap()
    }
    pub(crate) fn log_lines(&self) -> Vec<Value> {
        log_lines(&self.log_path())
    }
}

/// The lines of a log. Every event must be a kind listed in
/// [`crate::event_kind::ALL`], so each test reading a log checks it.
///
/// Only lines ended by a newline are read. The daemon appends each line
/// with one write, but a reader of a regular file can still see part of a
/// write in progress (the kernel copies it page by page), so a test that
/// reads the log of a running daemon may find the start of the next line
/// after the last newline. That tail is left for a later read; every
/// complete line must still parse.
fn log_lines(p: &Path) -> Vec<Value> {
    let bytes = std::fs::read(p).unwrap();
    let complete = bytes
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(&bytes[..0], |end| &bytes[..=end]);
    let lines: Vec<Value> = complete
        .split_inclusive(|&b| b == b'\n')
        .map(|l| serde_json::from_slice(l.strip_suffix(b"\n").unwrap_or(l)).unwrap())
        .collect();
    for l in &lines {
        let kind = l["event"].as_str().unwrap();
        assert!(
            crate::event_kind::is_known(kind),
            "event kind {kind} is not in event_kind::ALL"
        );
    }
    lines
}

// ---------------------------------------------------------------- client

pub(crate) fn raw(path: &Path, line: &[u8]) -> Vec<u8> {
    let mut s = UnixStream::connect(path).unwrap();
    s.set_read_timeout(Some(ANSWER_PATIENCE)).unwrap();
    s.write_all(line).unwrap();
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).unwrap();
    buf
}

pub(crate) fn call<R, T>(d: &Daemon, k: Kind, req: &R) -> Result<T, ErrorBody>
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

/// [`call`] once the core is free: a `busy` answer means the request was
/// withdrawn unrun (the core was still on earlier work for longer than
/// `core_wait`), so it is sent again until another answer comes, within
/// [`PATIENCE`]. The cache can show a procedure's end state before the
/// core has ended that work, so a test that sends the next request then
/// waits for the core by its answer, not by time. For requests a test
/// needs answered, never for those it expects to be `busy`.
pub(crate) fn call_when_free<R, T>(d: &Daemon, k: Kind, req: &R) -> Result<T, ErrorBody>
where
    R: serde::Serialize + pezate_ipc::Fields,
    T: for<'de> serde::Deserialize<'de>,
{
    let t = Instant::now();
    loop {
        match call(d, k, req) {
            Err(e) if e.code == "busy" => {
                assert!(t.elapsed() < PATIENCE, "timed out: the core is free");
                std::thread::sleep(Duration::from_millis(20));
            }
            r => return r,
        }
    }
}

pub(crate) fn status(d: &Daemon) -> StatusReply {
    call(d, Kind::Admin, &AdminRequest::Status {}).unwrap()
}

pub(crate) fn list(d: &Daemon) -> Vec<Listed> {
    call(d, Kind::Admin, &AdminRequest::List { state: None }).unwrap()
}

pub(crate) fn state_of(d: &Daemon, id: &str) -> Option<State> {
    list(d)
        .into_iter()
        .find(|p| p.plan_id == id)
        .map(|p| p.state)
}

pub(crate) fn procedure(host_id: &str, id: &str, pkg: &str) -> Vec<u8> {
    procedure_with(host_id, id, pkg, vec![])
}

pub(crate) fn procedure_with(host_id: &str, id: &str, pkg: &str, extra: Vec<Step>) -> Vec<u8> {
    let from = if pkg == "openssl" {
        "3.0.13-1"
    } else {
        "1.2.13-1"
    };
    let p = Procedure {
        schema: plan::SCHEMA.into(),
        plan_id: id.into(),
        host_id: host_id.into(),
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: INV.into(),
        steps: vec![
            Step::Snapshot {},
            Step::Package(PackageStep {
                action: PackageAction::Upgrade,
                name: pkg.into(),
                from: from.into(),
                to: Some(format!("{from}.1")),
                cves: vec![],
            }),
        ]
        .into_iter()
        .chain(extra)
        .collect(),
        explain: None,
        notices_incomplete: false,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    plan::canonical(&p).unwrap()
}

/// Submit and give the auditor's (empty) marks.
pub(crate) fn submit(d: &Daemon, id: &str, pkg: &str) {
    submit_with(d, id, pkg, vec![]);
}

/// [`submit`], with more steps after the upgrade.
pub(crate) fn submit_with(d: &Daemon, id: &str, pkg: &str, extra: Vec<Step>) {
    let host_id = status(d).host_id;
    let bytes = procedure_with(&host_id, id, pkg, extra);
    let _: pezate_ipc::Submitted = call_when_free(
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
    let _: pezate_ipc::Empty = call_when_free(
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

pub(crate) fn approve(d: &Daemon, key: &Key, id: &str) -> State {
    let shown: Shown =
        call_when_free(d, Kind::Admin, &AdminRequest::Show { plan_id: id.into() }).unwrap();
    call_when_free(
        d,
        Kind::Admin,
        &AdminRequest::Approve {
            plan_id: id.into(),
            plan_hash: shown.plan_hash,
            txn_hash: shown.txn_hash,
            signature: key.sign(shown.record.as_bytes()),
        },
    )
    .unwrap()
}

pub(crate) fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < PATIENCE, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Wait until every plan in `ids` is `done`, moving the fake clock past
/// the second health check whenever one waits for it.
pub(crate) fn wait_done(e: &Env, d: &Daemon, ids: &[&str]) {
    wait_for("done", || {
        let states: Vec<Option<State>> = ids.iter().map(|id| state_of(d, id)).collect();
        if states.contains(&Some(State::Verifying)) {
            e.seen.lock().unwrap().clock += 300;
        }
        states.iter().all(|s| *s == Some(State::Done))
    });
}

// ---------------------------------------------------------------- tests

/// `list` gives each procedure's creation time and the fixed-form summary
/// of its package steps, in `status` too, and keeps to the state asked.
#[test]
fn list_gives_the_created_time_and_the_summary() {
    let e = env("list");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let l = list(&d);
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].created_at.as_deref(), Some("2026-11-21T03:00:00Z"));
    assert_eq!(l[0].summary.as_deref(), Some("1 package: openssl"));
    assert_eq!(status(&d).plans, l);
    let only = |s: State| -> Vec<Listed> {
        call(&d, Kind::Admin, &AdminRequest::List { state: Some(s) }).unwrap()
    };
    assert_eq!(only(State::Pending), l);
    assert!(only(State::Done).is_empty());
    d.stop().unwrap();
}

#[test]
fn starts_again_from_good_state() {
    let e = env("good");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let before = status(&d);
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    d.stop().unwrap();

    let d = e.start();
    let after = status(&d);
    assert_eq!(after.host_id, before.host_id);
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    // The stop and the new start were logged after the old head.
    assert!(after.log.seq > before.log.seq);
    let events: Vec<String> = e
        .log_lines()
        .iter()
        .map(|l| l["event"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(events.first().map(String::as_str), Some("daemon_start"));
    assert!(events.contains(&"plan_accepted".to_string()));
    assert!(events.contains(&"audit_marks".to_string()));
    assert!(events.contains(&"daemon_stop".to_string()));
    assert!(!events.contains(&"state_behind_log".to_string()));
    // The planner's head was recorded with the acceptance.
    let accepted = e
        .log_lines()
        .into_iter()
        .find(|l| l["event"] == "plan_accepted")
        .unwrap();
    assert_eq!(accepted["data"]["planner_audit_head"], HEAD);
    // Codes and hashes only: the plan id is not in the log.
    assert!(!std::fs::read_to_string(e.log_path())
        .unwrap()
        .contains("pp-1"));
    d.stop().unwrap();
}

#[test]
fn status_shows_the_log_head() {
    let e = env("head");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let s = status(&d);
    let last = e.log_lines().pop().unwrap();
    assert_eq!(s.log.file, FIRST_LOG);
    assert_eq!(s.log.seq, last["seq"].as_u64());
    assert_eq!(Some(s.log.hash.as_str()), last["hash"].as_str());
    // The state file records the same head.
    let saved = e.saved();
    assert_eq!(saved.log.last_seq, s.log.seq);
    assert_eq!(saved.log.head, s.log.hash);
    assert!(!s.paused);
    d.stop().unwrap();
}

#[test]
fn truncated_log_is_refused() {
    let e = env("trunc");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let text = std::fs::read_to_string(e.log_path()).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    lines.pop();
    let cut: String = lines.iter().fold(String::new(), |mut s, l| {
        use std::fmt::Write;
        let _ = writeln!(s, "{l}");
        s
    });
    std::fs::write(e.log_path(), cut).unwrap();
    assert_eq!(e.start_with(None).err().unwrap().code, "log_truncated");
    // A missing log with a recorded head is the same.
    std::fs::remove_file(e.log_path()).unwrap();
    assert_eq!(e.start_with(None).err().unwrap().code, "log_truncated");
    assert!(!e.log_path().exists(), "no empty log was created");
}

#[test]
fn replaced_log_is_refused() {
    let e = env("mismatch");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let saved = e.saved();
    let n = e.log_lines().len();
    // A whole new log with the right genesis and more lines: a valid chain,
    // but not the one the state was written with.
    std::fs::remove_file(e.log_path()).unwrap();
    let (uid, _) = me();
    let mut forged = pezate_auditlog::Log::open(&e.log_path(), &saved.log.genesis, uid).unwrap();
    for _ in 0..n + 2 {
        forged
            .append("2026-11-21T04:00:00Z", "forged", serde_json::json!({}))
            .unwrap();
    }
    drop(forged);
    assert_eq!(e.start_with(None).err().unwrap().code, "log_mismatch");
    // Another genesis is a mismatch too.
    std::fs::remove_file(e.log_path()).unwrap();
    let mut other = pezate_auditlog::Log::open(&e.log_path(), HEAD, uid).unwrap();
    other
        .append("2026-11-21T04:00:00Z", "forged", serde_json::json!({}))
        .unwrap();
    drop(other);
    assert_eq!(e.start_with(None).err().unwrap().code, "log_mismatch");
}

#[test]
fn missing_state_with_a_log_is_refused() {
    let e = env("nostate");
    let d = e.start();
    d.stop().unwrap();
    std::fs::remove_file(e.state_path()).unwrap();
    assert_eq!(e.start_with(None).err().unwrap().code, "state_missing");
}

#[test]
fn crash_between_log_and_state_is_recovered() {
    let e = env("crash");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let old_state = std::fs::read(e.state_path()).unwrap();
    let old_lines = e.log_lines().len();

    let d = e.start();
    submit(&d, "pp-2", "zlib1g");
    d.stop().unwrap();
    // As if every state write since then was lost: the log is ahead.
    std::fs::write(e.state_path(), &old_state).unwrap();
    let ahead = e.log_lines().len() - old_lines;
    assert!(ahead > 0);

    let d = e.start();
    // The state is the one on disk; what only the log saw is gone, and the
    // planner (which got no answer in a real crash) submits again.
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    assert_eq!(state_of(&d, "pp-2"), None);
    let lines = e.log_lines();
    let behind = lines
        .iter()
        .find(|l| l["event"] == "state_behind_log")
        .unwrap();
    assert_eq!(behind["data"]["lines"].as_u64(), Some(ahead as u64));
    // The state is bound to the whole log again.
    let s = status(&d);
    assert_eq!(e.saved().log.last_seq, s.log.seq);
    assert_eq!(s.log.seq, lines.last().unwrap()["seq"].as_u64());
    submit(&d, "pp-2", "zlib1g");
    d.stop().unwrap();
    // And the next start is clean.
    let d = e.start();
    assert_eq!(state_of(&d, "pp-2"), Some(State::Pending));
    d.stop().unwrap();
}

/// The first start records the genesis of the first log file,
/// and `status` reports it as `log.genesis`.
#[test]
fn first_start_records_first_genesis() {
    let e = env("first-genesis");
    let d = e.start();
    let s = status(&d);
    d.stop().unwrap();
    let saved = e.saved();
    assert_eq!(saved.v, crate::audit::SAVED_VERSION);
    let g = saved.first_genesis.clone().unwrap();
    assert_eq!(g, saved.log.genesis);
    assert_eq!(s.log.genesis.as_deref(), Some(g.as_str()));
    let bytes = std::fs::read(e.log_path()).unwrap();
    pezate_auditlog::verify(&bytes, Some(&g)).unwrap();
}

/// Rotate once more, as a start after a crash right after step 1 of a
/// rotation does (the executor's own code finishes it).
fn rotate_at_start(e: &Env, next: &str) {
    let mut saved = e.saved();
    saved.log.rotating = Some(crate::audit::Rotating {
        file: next.into(),
        genesis: saved.log.head.clone(),
    });
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
}

/// Two rotations change the current file's genesis but not the
/// first file's, and the files chain from it to the head `status` gives,
/// as `pezate audit` walks them.
#[test]
fn first_genesis_survives_rotations() {
    let e = env("first-genesis-rot");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let g = e.saved().first_genesis.unwrap();
    rotate_at_start(&e, "audit.1.jsonl");
    let d = e.start();
    submit(&d, "pp-2", "openssl");
    d.stop().unwrap();
    rotate_at_start(&e, "audit.2.jsonl");
    let d = e.start();
    let s = status(&d);
    d.stop().unwrap();
    assert_eq!(s.log.file, "audit.2.jsonl");
    assert_eq!(s.log.genesis.as_deref(), Some(g.as_str()));
    let saved = e.saved();
    assert_eq!(saved.first_genesis.as_deref(), Some(g.as_str()));
    assert_ne!(saved.log.genesis, g);
    // The chain, from the first file's genesis to the reported head.
    let mut genesis = g.clone();
    let mut last = None;
    for name in ["audit.jsonl", "audit.1.jsonl", "audit.2.jsonl"] {
        let bytes = std::fs::read(e.root.join("log").join(name)).unwrap();
        let sum = pezate_auditlog::verify(&bytes, Some(&genesis)).unwrap();
        assert_eq!(sum.first_prev.as_deref(), Some(genesis.as_str()), "{name}");
        genesis = pezate_auditlog::rotate_genesis(&sum).unwrap_or(genesis);
        last = sum.last_hash;
    }
    // To the head recorded at the stop (which may have written past the
    // `status` answer's head).
    assert_eq!(last.as_deref(), Some(saved.log.head.as_str()));
    // And a later start keeps it.
    let d = e.start();
    assert_eq!(status(&d).log.genesis.as_deref(), Some(g.as_str()));
    d.stop().unwrap();
}

/// A state of version 7 has no first genesis. It loads, is
/// written back as the current version still without one, and `status`
/// leaves `log.genesis` out: it is never taken from the log's first line.
/// A recorded value that is not the first file's genesis is refused.
#[test]
fn v7_state_has_no_first_genesis() {
    let e = env("first-genesis-v7");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    let mut saved = e.saved();
    let g = saved.first_genesis.take().unwrap();
    saved.v = 7;
    let bytes = serde_json::to_vec(&saved).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("first_genesis"));
    std::fs::write(e.state_path(), &bytes).unwrap();
    let d = e.start();
    let s = status(&d);
    let raw: Value = call(&d, Kind::Admin, &AdminRequest::Status {}).unwrap();
    d.stop().unwrap();
    assert_eq!(s.log.genesis, None);
    assert!(raw["log"].get("genesis").is_none(), "{raw}");
    let saved = e.saved();
    assert_eq!(saved.v, crate::audit::SAVED_VERSION);
    assert_eq!(saved.first_genesis, None);
    // Nothing fills it later either.
    let d = e.start();
    assert_eq!(status(&d).log.genesis, None);
    d.stop().unwrap();
    // While the first file is current, a recorded value must be its
    // genesis.
    let mut saved = e.saved();
    assert_eq!(saved.log.genesis, g);
    saved.first_genesis = Some(format!("sha256:{}", "e".repeat(64)));
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
    assert_eq!(e.try_start().err().unwrap().code, "state_invalid");
}

#[test]
fn half_done_rotation_is_finished() {
    let e = env("rotate");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    d.stop().unwrap();
    // Crashed right after recording the rotation (step 1).
    let mut saved = e.saved();
    let old_head = saved.log.head.clone();
    saved.log.rotating = Some(crate::audit::Rotating {
        file: "audit.1.jsonl".into(),
        genesis: old_head.clone(),
    });
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();

    let d = e.start();
    let s = status(&d);
    assert_eq!(s.log.file, "audit.1.jsonl");
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    let new = e.root.join("log/audit.1.jsonl");
    let bytes = std::fs::read(&new).unwrap();
    // The new file continues the old chain.
    let sum = pezate_auditlog::verify(&bytes, Some(&old_head)).unwrap();
    assert_eq!(sum.last_hash.as_deref(), Some(s.log.hash.as_str()));
    let saved = e.saved();
    assert_eq!(saved.log.genesis, old_head);
    assert!(saved.log.rotating.is_none());
    // The old file is left as it was.
    assert_eq!(
        log_lines(&e.log_path()).last().unwrap()["hash"].as_str(),
        Some(old_head.as_str())
    );
    d.stop().unwrap();
    let d = e.start();
    assert_eq!(status(&d).log.file, "audit.1.jsonl");
    d.stop().unwrap();
}

#[test]
fn peers_not_allowed_are_refused_before_reading() {
    let mut e = env("peer");
    let (uid, _) = me();
    // Denied wins over listed and over `any`.
    let deny = |mut s: SocketSpec| {
        s.policy = Policy {
            uids: vec![uid],
            any: true,
            deny_uids: vec![uid],
        };
        s
    };
    e.opts.plan = deny(e.opts.plan.clone());
    e.opts.audit = deny(e.opts.audit.clone());
    e.opts.admin = deny(e.opts.admin.clone());
    let d = e.start();
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        // Nothing is written: the refusal comes without waiting for the
        // request. The daemon's read timeout is twice this client's, so a
        // daemon that waited for the request would make this read time out.
        let mut s = UnixStream::connect(d.socket(k)).unwrap();
        s.set_read_timeout(Some(PATIENCE)).unwrap();
        let t = Instant::now();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).unwrap();
        assert!(t.elapsed() < PATIENCE, "{k:?}");
        let r: pezate_ipc::Response<Value> = pezate_ipc::parse_response(&buf).unwrap();
        assert_eq!(r.error.unwrap().code, "peer_not_allowed", "{k:?}");
    }
    // A full request is refused the same way and changes nothing.
    let bytes = procedure(&e.saved().host_id, "pp-1", "openssl");
    let line = pezate_ipc::encode_request(&PlanRequest::Submit {
        plan: String::from_utf8(bytes).unwrap(),
        planner_audit_head: HEAD.into(),
        scripts: vec![],
        config_sha256: None,
        planner_audit_genesis: None,
    })
    .unwrap();
    // The request is never read, so closing may reset the connection
    // before the refusal arrives; either way nothing was stored.
    let mut s = UnixStream::connect(d.socket(Kind::Plan)).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    let _ = s.write_all(&line);
    let mut out = Vec::new();
    match s.read_to_end(&mut out) {
        Ok(_) => {
            let r: pezate_ipc::Response<Value> = pezate_ipc::parse_response(&out).unwrap();
            assert_eq!(r.error.unwrap().code, "peer_not_allowed");
        }
        Err(e) => assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset),
    }
    d.stop().unwrap();
    let inner: Value = serde_json::from_str(e.saved().exec.as_deref().unwrap_or("{}")).unwrap();
    assert!(
        inner
            .get("plans")
            .is_none_or(|p| p.as_array().is_some_and(Vec::is_empty)),
        "no procedure was stored"
    );
}

#[test]
fn admin_membership_is_left_to_the_kernel() {
    let (uid, gid) = me();
    let peer = |uid, gid| pezate_exec_host::peer::Peer {
        pid: Some(1),
        uid,
        gid,
    };
    // Service users, the executor itself, and root.
    let (planner, collector, auditor, executor) = (990, 991, 992, 993);
    let admin = Policy {
        uids: vec![0],
        any: true,
        deny_uids: vec![planner, collector, auditor, executor],
    };
    // A person whose primary group is their own (pezate-admin only as a
    // supplementary group, which SO_PEERCRED does not show).
    assert!(admin.allows(&peer(1000, 1000)));
    assert!(admin.allows(&peer(0, 0)));
    for service in [planner, collector, auditor, executor] {
        // Refused even with pezate-admin (995) as the primary group.
        assert!(!admin.allows(&peer(service, 995)), "{service}");
    }
    // plan.sock and audit.sock stay exact.
    let plan = Policy {
        uids: vec![planner],
        any: false,
        deny_uids: vec![],
    };
    assert!(plan.allows(&peer(planner, 1)));
    assert!(!plan.allows(&peer(1000, planner)));
    assert!(!plan.allows(&peer(0, 0)));

    // Live: this test's user, whose primary gid is not the admin group the
    // policy would have named, gets in on admin.sock...
    let mut e = env("member");
    e.opts.admin.policy = Policy {
        uids: vec![0],
        any: true,
        deny_uids: vec![uid.wrapping_add(1), uid.wrapping_add(2)],
    };
    e.opts.admin.dir_group = gid;
    let d = e.start();
    assert!(!status(&d).paused);
    d.stop().unwrap();
    // ...and is refused once it is one of the service uids.
    e.opts.admin.policy.deny_uids.push(uid);
    let d = e.start();
    // (Nothing is sent: an unread request may reset the connection.)
    let mut c = UnixStream::connect(d.socket(Kind::Admin)).unwrap();
    c.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut buf = Vec::new();
    c.read_to_end(&mut buf).unwrap();
    let r: pezate_ipc::Response<Value> = pezate_ipc::parse_response(&buf).unwrap();
    assert_eq!(r.error.unwrap().code, "peer_not_allowed");
    d.stop().unwrap();
}

#[test]
fn journal_line_has_the_status_log_head() {
    let e = env("journal");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let s = status(&d);
    d.stop().unwrap();
    let mut b = e.saved().log;
    // The state at the time of the status answer: same values.
    b.last_seq = s.log.seq;
    b.head = s.log.hash.clone();
    assert_eq!(crate::dhost::LogHead::of(&b), s.log);
    let line = crate::audit::journal_line(&b, "x");
    assert_eq!(
        line,
        format!(
            "<6>pezated-exec audit_head file={} seq={} hash={} event=x",
            s.log.file,
            s.log.seq.unwrap(),
            s.log.hash
        )
    );
    // Field names and order are the status answer's; the first file's
    // genesis follows the head.
    let json = serde_json::to_string(&s.log).unwrap();
    assert_eq!(
        json,
        format!(
            "{{\"file\":\"{}\",\"seq\":{},\"hash\":\"{}\",\"genesis\":\"{}\"}}",
            s.log.file,
            s.log.seq.unwrap(),
            s.log.hash,
            e.saved().first_genesis.unwrap()
        )
    );
    b.last_seq = None;
    assert!(crate::audit::journal_line(&b, "x").contains(" seq=null "));
}

#[test]
fn socket_files_have_the_configured_mode() {
    let e = env("modes");
    let d = e.start();
    use std::os::unix::fs::MetadataExt;
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        let path = d.socket(k);
        assert_eq!(path, e.run.join(k.dir()).join(k.file()));
        let m = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(m.mode() & 0o777, 0o660, "{k:?}");
        // Never chowned: the socket keeps the daemon's group.
        assert_eq!(m.gid(), me().1);
    }
    let m = std::fs::metadata(e.log_path()).unwrap();
    assert_eq!(m.mode() & 0o777, 0o640);
    // A second daemon on the same state refuses.
    assert_eq!(e.start_with(None).err().unwrap().code, "already_running");
    d.stop().unwrap();
}

#[test]
fn socket_directories_are_checked() {
    use std::os::unix::fs::MetadataExt;
    for k in [Kind::Plan, Kind::Admin, Kind::Audit] {
        let e = env("sockdir");
        let dir = e.run.join(k.dir());
        let fails = |e: &Env| {
            let r = e.start_with(None);
            let err = r.err().expect("must refuse");
            assert_eq!(err.code, "socket_dir_invalid", "{k:?}");
            // Nothing was bound, in any directory.
            for k2 in [Kind::Plan, Kind::Admin, Kind::Audit] {
                assert!(!e.run.join(k2.dir()).join(k2.file()).exists());
            }
        };
        // Open to others, or writable by the group.
        for mode in [0o755, 0o770, 0o751, 0o752, 0o757] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            fails(&e);
        }
        // Without the setgid bit the socket would get our primary group.
        for mode in [0o700, 0o750, 0o710] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            fails(&e);
        }
        // Owner-only and owner plus group read and search are fine.
        for mode in [0o2700, 0o2750, 0o2710] {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            e.start().stop().unwrap();
        }
        // Another group than expected.
        let mut e2 = env("sockgrp");
        let gid = std::fs::metadata(e2.run.join(k.dir())).unwrap().gid();
        let spec = match k {
            Kind::Plan => &mut e2.opts.plan,
            Kind::Admin => &mut e2.opts.admin,
            Kind::Audit => &mut e2.opts.audit,
        };
        spec.dir_group = gid.wrapping_add(1);
        fails(&e2);
        // A link, a file, or nothing.
        std::fs::remove_dir(&dir).unwrap();
        fails(&e);
        std::fs::write(&dir, b"").unwrap();
        fails(&e);
        std::fs::remove_file(&dir).unwrap();
        std::os::unix::fs::symlink(&e.run, &dir).unwrap();
        fails(&e);
        // Another owner than expected.
        let mut e3 = env("sockown");
        e3.opts.runtime_owner = me().0.wrapping_add(1);
        let err = e3.start_with(None).err().unwrap();
        assert!(matches!(
            err.code,
            "runtime_dir_invalid" | "socket_dir_invalid"
        ));
    }
}

#[test]
fn oversized_message_is_refused() {
    let e = env("big");
    let d = e.start();
    let path = d.socket(Kind::Admin);
    let mut s = UnixStream::connect(&path).unwrap();
    s.set_read_timeout(Some(PATIENCE)).unwrap();
    let mut w = s.try_clone().unwrap();
    let writer = std::thread::spawn(move || {
        let big = vec![b'a'; pezate_ipc::MAX_MESSAGE + 4096];
        let _ = w.write_all(&big);
    });
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf);
    writer.join().unwrap();
    let r: pezate_ipc::Response<Value> = pezate_ipc::parse_response(&buf).unwrap();
    assert_eq!(r.error.unwrap().code, "too_large");
    // A malformed one is answered with its code, and the daemon goes on.
    let out = raw(&path, b"{\"v\":1,\"op\":\"pause\",\"args\":{},\"x\":1}\n");
    let r: pezate_ipc::Response<Value> = pezate_ipc::parse_response(&out).unwrap();
    assert_eq!(r.error.unwrap().code, "bad_request");
    assert!(!status(&d).paused);
    d.stop().unwrap();
}

#[test]
fn approved_runs_go_one_at_a_time_in_order() {
    let e = env("order");
    let d = e.start();
    let _: pezate_ipc::Empty = call(&d, Kind::Admin, &AdminRequest::Pause {}).unwrap();
    submit(&d, "pp-a", "openssl");
    submit(&d, "pp-b", "zlib1g");
    // Approved b first, then a.
    assert_eq!(approve(&d, &e.key, "pp-b"), State::Approved);
    assert_eq!(approve(&d, &e.key, "pp-a"), State::Approved);
    assert!(e.seen.lock().unwrap().log.is_empty(), "paused: nothing ran");
    let _: pezate_ipc::Empty = call(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap();
    wait_done(&e, &d, &["pp-a", "pp-b"]);
    let seen = e.seen.lock().unwrap();
    assert_eq!(seen.log, ["apply zlib1g", "apply openssl"]);
    assert_eq!(seen.max_active, 1);
    drop(seen);
    // Approvals carry the approver's uid; steps and the snapshot are logged.
    let lines = e.log_lines();
    let approved: Vec<&Value> = lines
        .iter()
        .filter(|l| l["event"] == "state_changed" && l["data"]["to"] == "approved")
        .collect();
    assert_eq!(approved.len(), 2);
    assert!(approved
        .iter()
        .all(|l| l["data"]["uid"].as_u64() == Some(u64::from(me().0))));
    assert!(lines
        .iter()
        .any(|l| l["event"] == "snapshot_recorded" && l["data"]["snapshot"] == "42"));
    // With the counts of the default checks' baseline, never their names.
    let snap = lines
        .iter()
        .find(|l| l["event"] == "snapshot_recorded")
        .unwrap();
    assert_eq!(snap["data"]["baseline_ports"], 2);
    assert_eq!(snap["data"]["baseline_ports_truncated"], false);
    assert_eq!(snap["data"]["baseline_units"], 0);
    assert_eq!(snap["data"]["baseline_operated"], 0);
    assert_eq!(snap["data"]["baseline_failed_units"], 0);
    assert_eq!(snap["data"]["baseline_profiles"], 0);
    assert_eq!(snap["data"].get("ports"), None);
    assert!(lines
        .iter()
        .any(|l| l["event"] == "step_started" && l["data"]["step"] == 1));
    // A manual rollback needs its record shown first.
    let r: Result<Value, ErrorBody> = call(
        &d,
        Kind::Admin,
        &AdminRequest::Rollback {
            plan_id: "pp-a".into(),
            cancel: false,
            signature: "x".into(),
        },
    );
    assert_eq!(r.unwrap_err().code, "not_shown");
    d.stop().unwrap();
}

#[test]
fn interrupted_run_is_not_resumed() {
    let e = env("interrupt");
    let gate = Arc::new(Gate::default());
    let d = e.start_with(Some(gate.clone())).unwrap();
    submit(&d, "pp-1", "openssl");
    approve(&d, &e.key, "pp-1");
    {
        let mut entered = gate.entered.lock().unwrap();
        let t = Instant::now();
        while !*entered {
            assert!(t.elapsed() < PATIENCE, "timed out: run entered apply");
            entered = gate
                .cv
                .wait_timeout(entered, Duration::from_millis(100))
                .unwrap()
                .0;
        }
    }
    // While the run is going on, status is answered from the last save.
    let s = status(&d);
    assert_eq!(s.running.as_deref(), Some("pp-1"));
    // Power is lost now: take the disk as it is.
    let e2 = env("interrupt2");
    std::fs::copy(e.state_path(), e2.state_path()).unwrap();
    std::fs::copy(e.log_path(), e2.log_path()).unwrap();
    std::fs::set_permissions(e2.log_path(), std::fs::Permissions::from_mode(0o640)).unwrap();
    // Let the first daemon finish.
    *gate.released.lock().unwrap() = true;
    gate.cv.notify_all();
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();

    let d2 = e2.start();
    // Rolled back as the architecture says; this fake's rollback fails, so
    // the procedure needs a person and the executor pauses.
    assert_eq!(state_of(&d2, "pp-1"), Some(State::NeedsAttention));
    let s = status(&d2);
    assert!(s.paused);
    assert!(s.running.is_none());
    let seen = e2.seen.lock().unwrap();
    assert_eq!(seen.log, ["rollback 42"], "apply was not run again");
    drop(seen);
    let restore: Vec<Value> = e2
        .log_lines()
        .into_iter()
        .filter(|l| l["data"]["op"] == "restore")
        .collect();
    assert!(restore.iter().any(|l| l["data"]["to"] == "needs_attention"
        && l["data"]["reason"] == "not_implemented"
        && l["data"]["failure"] == "interrupted"));
    assert!(restore.iter().any(|l| l["event"] == "paused"));
    d2.stop().unwrap();
}

#[test]
fn listen_fds_are_parsed() {
    use crate::env::listen_fds;
    assert_eq!(listen_fds(None, None, None, 10).unwrap(), None);
    assert_eq!(listen_fds(Some("9"), Some("2"), None, 10).unwrap(), None);
    assert_eq!(
        listen_fds(Some("10"), Some("2"), Some("plan:admin"), 10).unwrap(),
        Some(vec![(3, "plan".into()), (4, "admin".into())])
    );
    assert_eq!(listen_fds(Some("10"), Some("0"), None, 10).unwrap(), None);
    for (pid, n, names) in [("x", "1", None), ("10", "-1", None), ("10", "2", Some("a"))] {
        assert_eq!(
            listen_fds(Some(pid), Some(n), names, 10).unwrap_err().code,
            "bad_environment"
        );
    }
}

#[test]
fn admin_sock_denies_every_service_user_on_the_host() {
    use crate::env::{admin_deny_uids, ADMIN_DENIED_USERS};
    let line = |name: &str, uid: u32| format!("{name}:x:{uid}:{uid}::/:/usr/sbin/nologin\n");
    // Every service user present, with people and root beside them.
    let mut all = String::from("root:x:0:0::/root:/bin/sh\n");
    for (i, name) in ADMIN_DENIED_USERS.iter().enumerate() {
        all.push_str(&line(name, 900 + i as u32));
    }
    all.push_str(&line("alice", 1000));
    all.push_str(&line("pezate-healthcheck-x", 990));
    assert_eq!(
        admin_deny_uids(all.as_bytes(), 900),
        (900..908).collect::<Vec<u32>>()
    );
    // The daemon's own uid is denied even when it is no service user.
    assert_eq!(
        admin_deny_uids(all.as_bytes(), 4242),
        (900..908).chain([4242]).collect::<Vec<u32>>()
    );
    // Only the planner and the auditor (the ones the daemon requires):
    // the optional services are skipped, not an error.
    let few = format!("{}{}", line("pezate", 501), line("pezate-audit", 502));
    assert_eq!(admin_deny_uids(few.as_bytes(), 500), vec![500, 501, 502]);
    // Root and people are never added.
    let deny = admin_deny_uids(all.as_bytes(), 900);
    assert!(!deny.contains(&0) && !deny.contains(&1000) && !deny.contains(&990));
}

/// The users denied on admin.sock are the users the polkit deny rules
/// refuse (`SERVICE_USERS` in `packaging/polkit-1/pezate-deny.rules`).
/// The dynamic user `pezate-healthcheck` is in polkit's `DYNAMIC_USERS`
/// only: it is not in `/etc/passwd`, so it has no fixed uid to deny here.
#[test]
fn admin_sock_and_polkit_deny_the_same_users() {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/polkit-1/pezate-deny.rules");
    let rules = std::fs::read_to_string(path).unwrap();
    let line = rules
        .lines()
        .find(|l| l.trim_start().starts_with("var SERVICE_USERS = ["))
        .expect("SERVICE_USERS line");
    let inner = line
        .split_once('[')
        .and_then(|(_, r)| r.split_once(']'))
        .map(|(l, _)| l)
        .unwrap();
    let mut polkit: Vec<&str> = inner
        .split(',')
        .map(|n| n.trim().trim_matches('"'))
        .collect();
    let mut socket = crate::env::ADMIN_DENIED_USERS.to_vec();
    polkit.sort_unstable();
    socket.sort_unstable();
    assert_eq!(polkit, socket);
}

#[test]
fn log_names_and_exit_codes() {
    use crate::audit::{is_log_name, next_log_name};
    assert_eq!(
        next_log_name("audit.jsonl").as_deref(),
        Some("audit.1.jsonl")
    );
    assert_eq!(
        next_log_name("audit.9.jsonl").as_deref(),
        Some("audit.10.jsonl")
    );
    for bad in [
        "audit.0.jsonl",
        "audit.01.jsonl",
        "../audit.jsonl",
        "audit..jsonl",
        "x",
        "audit.1000000.jsonl",
        "audit.+1.jsonl",
    ] {
        assert!(!is_log_name(bad), "{bad}");
    }
    // The last rotation has no next one: the rotations are exhausted.
    assert!(is_log_name("audit.999999.jsonl"));
    assert_eq!(next_log_name("audit.999999.jsonl"), None);
    assert_eq!(
        next_log_name("audit.999998.jsonl").as_deref(),
        Some("audit.999999.jsonl")
    );
    assert_eq!(next_log_name("audit.0.jsonl"), None);
    assert_eq!(crate::codes::exit_code("log_rotation_exhausted"), 10);
    assert_eq!(
        crate::codes::exit_code("log_rotation_exhausted"),
        crate::codes::exit_code("log_rotation_failed")
    );
    assert_eq!(crate::codes::exit_code("log_truncated"), 8);
    assert_eq!(crate::codes::exit_code("log_mismatch"), 9);
    assert_eq!(crate::codes::exit_code("nope"), 1);
    let mut seen = std::collections::BTreeSet::new();
    for (c, _) in crate::codes::CODES {
        assert!(seen.insert(*c), "{c}");
    }
}

// ---------------------------------------------------------------- rollback

pub(crate) fn rollback_run(e: &Env, sim: Sim) -> (Daemon, Vec<Value>) {
    let d = e.start_sim(sim);
    submit(&d, "pp-1", "openssl");
    approve(&d, &e.key, "pp-1");
    wait_for("run ended", || {
        !matches!(
            state_of(&d, "pp-1"),
            Some(State::Approved | State::Running | State::RollingBack)
        )
    });
    let lines = e.log_lines();
    (d, lines)
}

#[test]
fn every_logged_event_kind_is_listed() {
    use pezate_exec_host::systemd_actions::JobResult;
    // A run that fails, rolls back and pauses, then a stop and a start:
    // most kinds appear in one log.
    let e = env("kinds");
    let (d, _) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    d.stop().unwrap();
    let d = e.start();
    d.stop().unwrap();
    let lines = e.log_lines();
    let kinds: Vec<&str> = lines.iter().filter_map(|l| l["event"].as_str()).collect();
    assert_eq!(kinds.len(), lines.len());
    for k in &kinds {
        assert!(crate::event_kind::is_known(k), "unlisted kind {k}");
    }
    for want in [
        crate::event_kind::DAEMON_START,
        crate::event_kind::PLAN_ACCEPTED,
        crate::event_kind::STATE_CHANGED,
        crate::event_kind::STEP_STARTED,
        crate::event_kind::SNAPSHOT_RECORDED,
        crate::event_kind::ROLLBACK_RESULT,
        crate::event_kind::PAUSED,
        crate::event_kind::DAEMON_STOP,
    ] {
        assert!(kinds.contains(&want), "{want} not logged: {kinds:?}");
    }
}

#[test]
fn auto_rollback_waits_for_reboot_with_audit() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("rb-ok");
    let (d, lines) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    assert!(status(&d).paused);
    let seen = e.seen.lock().unwrap();
    assert_eq!(
        seen.log,
        [
            "apply failed",
            "rollback 42",
            "start pezate-rollback@pp-1.service"
        ],
        "one start, exactly this unit"
    );
    drop(seen);
    let i = lines
        .iter()
        .position(|l| l["event"] == "rollback_result")
        .expect("rollback_result logged");
    let ev = &lines[i]["data"];
    assert_eq!(ev["code"], "rolled_back");
    assert_eq!(ev["snapshot"], 42);
    assert_eq!(ev["output_hash"], HEAD);
    assert_eq!(ev["job"], "done");
    assert_eq!(ev["op"], "run");
    assert!(plan::is_sha256(ev["plan_hash"].as_str().unwrap()));
    assert!(ev.get("plan_id").is_none(), "no planner-chosen text");
    // Logged before the state that follows from it.
    let j = lines
        .iter()
        .position(|l| l["event"] == "state_changed" && l["data"]["to"] == "awaiting_reboot")
        .unwrap();
    assert!(i < j);
    assert_eq!(lines[j]["data"]["reason"], "fake_failure");
    assert_eq!(lines[j]["data"]["failure"], "fake_failure");
    let rb = lines
        .iter()
        .position(|l| l["event"] == "state_changed" && l["data"]["to"] == "rolling_back")
        .unwrap();
    assert!(rb < i);
    d.stop().unwrap();
}

/// A resume while a plan awaits the reboot of its
/// rollback is refused with what remains, logged, and changes nothing.
#[test]
fn resume_while_awaiting_reboot_is_refused_and_logged() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("rb-resume");
    let (d, _) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    assert!(status(&d).paused);
    let err = call::<_, pezate_ipc::Empty>(&d, Kind::Admin, &AdminRequest::Resume {}).unwrap_err();
    assert_eq!(err.code, pezate_exec::HOST_BLOCKED);
    assert_eq!(
        err.detail,
        "not resumed: nothing can start while these remain: pp-1 awaiting_reboot fake_failure"
    );
    assert!(status(&d).paused, "nothing changed");
    let lines = e.log_lines();
    let ev = lines
        .iter()
        .rev()
        .find(|l| l["event"] == "request_refused")
        .expect("request_refused logged");
    let data = &ev["data"];
    assert_eq!(data["op"], "resume");
    assert_eq!(data["code"], pezate_exec::HOST_BLOCKED);
    assert_eq!(data["holds_total"], 1);
    let h = &data["holds"][0];
    assert_eq!(h["state"], "awaiting_reboot");
    assert_eq!(h["reason"], "fake_failure");
    assert_eq!(h["class"], Value::Null);
    assert!(plan::is_sha256(h["plan_hash"].as_str().unwrap()));
    assert!(h.get("plan_id").is_none(), "no planner-chosen text");
    assert!(
        !lines.iter().any(|l| l["event"] == "resumed"),
        "no resumed event"
    );
    d.stop().unwrap();
}

#[test]
fn auto_rollback_failures_need_attention() {
    use pezate_exec_host::systemd_actions::JobResult;
    for (end, code, want) in [
        (JobResult::Failed, "not_latest", "not_latest"),
        (
            JobResult::Failed,
            "snapper_failed",
            crate::rollback::OUTCOME_UNKNOWN,
        ),
        (
            JobResult::Failed,
            "rollback_started",
            crate::rollback::OUTCOME_UNKNOWN,
        ),
        (
            JobResult::Done,
            "not_latest",
            crate::rollback::RESULT_MISMATCH,
        ),
        (JobResult::Timeout, "rolled_back", crate::rollback::TIMEOUT),
    ] {
        let e = env("rb-fail");
        let (d, lines) = rollback_run(&e, e.sim(end, code));
        assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention), "{code}");
        let listed = list(&d);
        assert_eq!(listed[0].reason.as_deref(), Some(want), "{code}");
        assert!(status(&d).paused);
        let starts = e
            .seen
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|l| l.starts_with("start "))
            .count();
        assert_eq!(starts, 1, "{code}: never started twice");
        let ev = lines
            .iter()
            .find(|l| l["event"] == "rollback_result")
            .unwrap();
        assert_eq!(ev["data"]["code"], want);
        d.stop().unwrap();
    }
}

/// A failed switch whose helper listed two newer snapshots: the
/// procedure needs attention as before, and keeps the numbers, which the
/// `rollback_result` event, the state and `status` carry.
#[test]
fn a_failed_switch_reports_what_it_may_have_left() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("rb-left");
    let mut sim = e.sim(JobResult::Failed, "snapper_failed");
    sim.left_behind = Some(vec![45, 46]);
    let (d, lines) = rollback_run(&e, sim);
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    let listed = list(&d);
    assert_eq!(
        listed[0].reason.as_deref(),
        Some(crate::rollback::OUTCOME_UNKNOWN)
    );
    assert_eq!(listed[0].left_behind, Some(vec![45, 46]));
    assert_eq!(listed[0].left_behind_unread, None);
    let st = status(&d);
    let p = st.plans.iter().find(|p| p.plan_id == "pp-1").unwrap();
    assert_eq!(p.left_behind, Some(vec![45, 46]));
    let ev = lines
        .iter()
        .find(|l| l["event"] == "rollback_result")
        .unwrap();
    assert_eq!(ev["data"]["left_behind"], serde_json::json!([45, 46]));
    d.stop().unwrap();
    let exec: Value = serde_json::from_str(e.saved().exec.as_deref().unwrap()).unwrap();
    assert_eq!(exec["plans"][0]["left_behind"], serde_json::json!([45, 46]));
    // A start reads it back.
    let d = e.start();
    assert_eq!(list(&d)[0].left_behind, Some(vec![45, 46]));
    d.stop().unwrap();
}

/// The helper refused because systemd-tmpfiles had not made its result
/// directory (`result_dir_invalid`, exit 8, before any change): the job
/// fails with no result. The procedure needs attention with the fixed
/// reason `rollback_result_missing`, shown by `status` and carried by the
/// `needs_attention` notification; the executor pauses and never starts
/// the helper again on its own.
#[test]
fn rollback_with_no_result_directory_needs_attention() {
    use pezate_exec_host::systemd_actions::JobResult;
    use pezate_plan_model::notify::{Kind as NoteKind, Notification};
    let e = env("rb-nodir");
    let sim = e.sim(JobResult::Failed, "");
    std::fs::remove_dir(&sim.place.dir).unwrap();
    let (d, lines) = rollback_run(&e, sim);
    let want = crate::rollback::RESULT_MISSING;
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    assert_eq!(list(&d)[0].reason.as_deref(), Some(want));
    let st = status(&d);
    assert!(st.paused);
    let p = st.plans.iter().find(|p| p.plan_id == "pp-1").unwrap();
    assert_eq!(p.state, State::NeedsAttention);
    assert_eq!(p.reason.as_deref(), Some(want));
    let ev = lines
        .iter()
        .find(|l| l["event"] == "rollback_result")
        .unwrap();
    assert_eq!(ev["data"]["code"], want);
    assert_eq!(ev["data"]["job"], "job_failed");
    let starts = e
        .seen
        .lock()
        .unwrap()
        .log
        .iter()
        .filter(|l| l.starts_with("start "))
        .count();
    assert_eq!(starts, 1, "never started twice");
    let notes: Vec<Notification> = std::fs::read_dir(e.root.join("notify"))
        .unwrap()
        .filter_map(Result::ok)
        .filter_map(|f| Notification::parse(&std::fs::read(f.path()).ok()?).ok())
        .collect();
    let n = notes
        .iter()
        .find(|n| n.kind == NoteKind::NeedsAttention)
        .unwrap_or_else(|| panic!("{notes:?}"));
    assert!(n.codes.iter().any(|c| c == want), "{:?}", n.codes);
    d.stop().unwrap();
}

#[test]
fn manual_rollback_mode_starts_nothing() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("rb-manual");
    std::fs::write(
        e.root.join("etc/pezate.toml"),
        b"[host]\nprotection_level = \"PL1\"\n[rollback]\nmode = \"manual\"\n[allow]\npackages = [\"openssl\", \"zlib1g\", \"libfoo\"]\n",
    )
    .unwrap();
    let (d, lines) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    assert_eq!(
        list(&d)[0].reason.as_deref(),
        Some(pezate_exec::ROLLBACK_MANUAL_REQUIRED)
    );
    assert!(status(&d).paused);
    assert_eq!(
        e.seen.lock().unwrap().log,
        ["apply failed"],
        "nothing started"
    );
    assert!(!lines.iter().any(|l| l["event"] == "rollback_result"));
    assert!(lines.iter().any(|l| l["event"] == "state_changed"
        && l["data"]["from"] == "running"
        && l["data"]["to"] == "needs_attention"
        && l["data"]["reason"] == "rollback_manual_required"
        && l["data"]["failure"] == "fake_failure"));
    d.stop().unwrap();
}

#[test]
fn restart_mid_rollback_starts_nothing() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("rb-restart");
    let sim = e.sim(JobResult::Done, "rolled_back");
    let (d, _) = rollback_run(&e, sim.clone());
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
    // The result file the first run left stays in place.
    let result = sim.place.dir.join(crate::rollback::file_name("pp-1"));
    assert!(result.exists());
    // Make the stored state say rolling_back, as after a crash or a reboot
    // during the wait (the log binding does not cover the executor's part).
    let mut saved = e.saved();
    let mut exec: Value = serde_json::from_str(saved.exec.as_deref().unwrap()).unwrap();
    exec["plans"][0]["state"] = "rolling_back".into();
    exec["paused"] = false.into();
    saved.exec = Some(serde_json::to_string(&exec).unwrap());
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
    let before = e.seen.lock().unwrap().log.len();

    let d = e.start_sim(sim);
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    assert_eq!(
        list(&d)[0].reason.as_deref(),
        Some(crate::rollback::INTERRUPTED)
    );
    assert!(status(&d).paused);
    let seen = e.seen.lock().unwrap();
    assert_eq!(seen.log.len(), before, "nothing started: {:?}", seen.log);
    drop(seen);
    let lines = e.log_lines();
    assert!(lines.iter().any(|l| l["event"] == "state_changed"
        && l["data"]["op"] == "restore"
        && l["data"]["from"] == "rolling_back"
        && l["data"]["to"] == "needs_attention"
        && l["data"]["reason"] == "rollback_interrupted"));
    d.stop().unwrap();
}

// ---------------------------------------------------------------- placement

pub(crate) fn try_approve(d: &Daemon, key: &Key, id: &str) -> Result<State, ErrorBody> {
    let shown: Shown = call(d, Kind::Admin, &AdminRequest::Show { plan_id: id.into() }).unwrap();
    call(
        d,
        Kind::Admin,
        &AdminRequest::Approve {
            plan_id: id.into(),
            plan_hash: shown.plan_hash,
            txn_hash: shown.txn_hash,
            signature: key.sign(shown.record.as_bytes()),
        },
    )
}

fn placement_event(e: &Env) -> Value {
    e.log_lines()
        .into_iter()
        .rev()
        .find(|l| l["event"] == crate::event_kind::STATE_PLACEMENT)
        .expect("state_placement logged")["data"]
        .clone()
}

#[test]
fn state_inside_the_snapshot_refuses_approval() {
    for (inside, unknown, code) in [
        (true, false, pezate_exec::STATE_INSIDE_SNAPSHOT),
        (false, true, pezate_exec::STATE_LOCATION_UNKNOWN),
    ] {
        let e = env("place-in");
        {
            let mut s = e.seen.lock().unwrap();
            if inside {
                s.inside.push(e.opts.state_dir.clone());
            }
            if unknown {
                s.unmeasured.push(e.opts.log_dir.clone());
            }
        }
        let d = e.start();
        submit(&d, "pp-1", "openssl");
        // Read-only requests still answer.
        assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
        let err = try_approve(&d, &e.key, "pp-1").unwrap_err();
        assert_eq!(err.code, code);
        assert_eq!(state_of(&d, "pp-1"), Some(State::Pending), "unchanged");
        assert_eq!(status(&d).warnings, [code]);
        let lines = e.log_lines();
        assert!(lines.iter().any(|l| l["event"] == "request_refused"
            && l["data"]["op"] == "approve"
            && l["data"]["code"] == code));
        assert!(!lines
            .iter()
            .any(|l| l["event"] == "state_changed" && l["data"]["to"] == "approved"));
        let ev = placement_event(&e);
        assert_eq!(ev["blocked"], code);
        if inside {
            assert_eq!(ev["state"], "inside_root");
            assert_eq!(ev["log"], "separate");
        } else {
            assert_eq!(ev["log"], "unknown");
            assert_eq!(ev["log_detail"], "fake");
        }
        assert!(e.seen.lock().unwrap().log.is_empty(), "nothing ran");
        d.stop().unwrap();
    }
}

#[test]
fn places_the_sandbox_hides_reach_the_show_answer_apart() {
    let e = env("place-hidden");
    {
        let mut s = e.seen.lock().unwrap();
        s.hidden.push("/home".into());
        s.hidden.push("/root".into());
    }
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let raw: Value = call(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    // On the wire: its own key, never in the measured list nor among the
    // places not checked.
    assert_eq!(
        raw["outside_sandbox_hidden"],
        serde_json::json!(["/home", "/root"])
    );
    assert!(raw.get("outside_unchecked").is_none());
    let outside = raw["outside_snapshot"].as_array().unwrap();
    assert!(outside.contains(&Value::from("/var/log")));
    assert!(!outside.contains(&Value::from("/home")));
    assert!(!outside.contains(&Value::from("/root")));
    let shown: Shown = serde_json::from_value(raw).unwrap();
    assert_eq!(shown.outside_sandbox_hidden, ["/home", "/root"]);
    assert!(shown.outside_unchecked.is_empty());
    // Not a warning, and nothing is stopped.
    assert!(status(&d).warnings.is_empty());
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();
}

#[test]
fn state_outside_the_snapshot_works_and_is_shown() {
    let e = env("place-out");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let shown: Shown = call(
        &d,
        Kind::Admin,
        &AdminRequest::Show {
            plan_id: "pp-1".into(),
        },
    )
    .unwrap();
    assert!(shown.outside_unchecked.is_empty());
    assert!(shown.outside_sandbox_hidden.is_empty());
    let outside = shown.outside_snapshot.unwrap();
    for p in [&e.opts.state_dir, &e.opts.log_dir] {
        assert!(outside.contains(&p.to_string_lossy().to_string()), "{p:?}");
    }
    assert!(outside.contains(&"/var/log".to_string()));
    assert!(status(&d).warnings.is_empty());
    let ev = placement_event(&e);
    assert_eq!(ev["state"], "separate");
    assert_eq!(ev["log"], "separate");
    assert_eq!(ev["blocked"], Value::Null);
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();
}

#[test]
fn journal_inside_the_snapshot_is_only_reported() {
    let e = env("place-journal");
    e.seen
        .lock()
        .unwrap()
        .inside
        .push(PathBuf::from(pezate_exec::JOURNAL_DIR));
    let d = e.start();
    assert_eq!(
        status(&d).warnings,
        [pezate_ipc::warning::JOURNAL_INSIDE_SNAPSHOT]
    );
    assert_eq!(placement_event(&e)["journal"], "inside_root");
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();
}

/// A run that rolls back and waits for the reboot, with the default
/// snapshot 43 after the switch; then a start on another boot where the
/// backend reports `after`.
fn reboot_after_rollback(e: &Env, after: (Option<&str>, Option<&str>)) -> Daemon {
    let sim = e.sim(
        pezate_exec_host::systemd_actions::JobResult::Done,
        "rolled_back",
    );
    reboot_after(e, sim, after, (301, "/@/.snapshots/43/snapshot"))
}

/// As [`reboot_after_rollback`], with the helper's result from `sim` and
/// `root` as the subvolume mounted as `/` after the reboot.
fn reboot_after(
    e: &Env,
    sim: Sim,
    after: (Option<&str>, Option<&str>),
    root: (u64, &'static str),
) -> Daemon {
    reboot_after_with(e, sim, after, root, |_| {})
}

/// As [`reboot_after`], with `edit` called on the stopped daemon's files
/// just before the start after the reboot.
fn reboot_after_with(
    e: &Env,
    sim: Sim,
    after: (Option<&str>, Option<&str>),
    root: (u64, &'static str),
    edit: impl FnOnce(&Env),
) -> Daemon {
    let pos = |(d, b): (Option<&str>, Option<&str>)| pezate_exec::SnapshotPosition {
        default: d.map(str::to_string),
        booted: b.map(str::to_string),
    };
    e.seen.lock().unwrap().position = Some(pos((Some("43"), Some("41"))));
    let (d, _) = rollback_run(e, sim.clone());
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    // No warning yet: the configuration is not back before the reboot.
    // (The test host takes no look at /boot, so the wait is not watched.)
    assert!(status(&d)
        .warnings
        .iter()
        .all(|w| w == pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE));
    d.stop().unwrap();
    // A restart on the same boot changes nothing.
    let d = e.start_sim(sim.clone());
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
    {
        let mut s = e.seen.lock().unwrap();
        s.boot += 1;
        s.position = Some(pos(after));
        s.root = Some(root);
    }
    edit(e);
    e.start_sim(sim)
}

/// The state file of `e` with the executor's first procedure changed by
/// `f`, everything else (the log binding) kept: a state rewritten alone.
fn edit_first_plan(e: &Env, f: impl FnOnce(&mut serde_json::Map<String, Value>)) {
    let mut saved = e.saved();
    let mut exec: Value = serde_json::from_str(saved.exec.as_deref().unwrap()).unwrap();
    f(exec["plans"][0].as_object_mut().unwrap());
    saved.exec = Some(serde_json::to_string(&exec).unwrap());
    std::fs::write(e.state_path(), serde_json::to_vec(&saved).unwrap()).unwrap();
}

#[test]
fn after_the_reboot_the_state_must_agree_with_the_audit_log() {
    use pezate_exec_host::systemd_actions::JobResult;
    let on = (301, "/@/.snapshots/43/snapshot");
    let other = (302, "/@/.snapshots/44/snapshot");
    type Edit = fn(&mut serde_json::Map<String, Value>);
    type Case = (&'static str, (u64, &'static str), Edit, State, &'static str);
    let cases: [Case; 4] = [
        ("as logged", on, |_| {}, State::RolledBack, "fake_failure"),
        // The ID set to the subvolume mounted as `/` now: the landing
        // alone would pass, the log names 301.
        (
            "id changed",
            other,
            |p| {
                p.insert("rollback_target_id".into(), 302.into());
            },
            State::NeedsAttention,
            pezate_exec::ROLLBACK_UNVERIFIED,
        ),
        (
            "target changed",
            on,
            |p| {
                p.insert("rollback_target".into(), "44".into());
            },
            State::NeedsAttention,
            pezate_exec::ROLLBACK_UNVERIFIED,
        ),
        // Another procedure's hash: the log holds no rollback_result for
        // the procedure the state names.
        (
            "other procedure",
            on,
            |p| {
                p.insert(
                    "plan_hash".into(),
                    format!("sha256:{}", "0".repeat(64)).into(),
                );
            },
            State::NeedsAttention,
            pezate_exec::ROLLBACK_UNVERIFIED,
        ),
    ];
    for (what, root, edit, state, reason) in cases {
        let e = env("reboot-log");
        let sim = e.sim(JobResult::Done, "rolled_back");
        // snapper names nothing: only the record and `/` decide.
        let d = reboot_after_with(&e, sim, (None, None), root, |e| edit_first_plan(e, edit));
        assert_eq!(state_of(&d, "pp-1"), Some(state), "{what}");
        let p = list(&d).remove(0);
        assert_eq!(p.reason.as_deref(), Some(reason), "{what}");
        d.stop().unwrap();
    }
}

/// The landing check's detail is logged with the change to
/// needs_attention: here a state rewritten alone, its step-0 snapshot
/// changed, which the logged rollback_result also names.
#[test]
fn after_the_reboot_the_landing_detail_is_logged() {
    use pezate_exec_host::systemd_actions::JobResult;
    let on = (301, "/@/.snapshots/43/snapshot");
    let e = env("reboot-detail");
    let sim = e.sim(JobResult::Done, "rolled_back");
    // The helper's result names the step-0 snapshot, and so does the
    // logged event.
    let d = reboot_after_with(&e, sim, (None, None), on, |e| {
        let lines = e.log_lines();
        let ev = lines
            .iter()
            .rfind(|l| l["event"] == crate::event_kind::ROLLBACK_RESULT)
            .unwrap();
        assert_eq!(ev["data"]["snapshot"], 42);
        assert!(pezate_plan_model::is_sha256(
            ev["data"]["plan_hash"].as_str().unwrap()
        ));
        edit_first_plan(e, |p| {
            assert_eq!(p["snapshot"], "42");
            p.insert("snapshot".into(), "40".into());
        })
    });
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    let p = list(&d).remove(0);
    assert_eq!(p.reason.as_deref(), Some(pezate_exec::ROLLBACK_UNVERIFIED));
    d.stop().unwrap();
    let lines = e.log_lines();
    let changed = lines
        .iter()
        .rfind(|l| {
            l["event"] == crate::event_kind::STATE_CHANGED && l["data"]["to"] == "needs_attention"
        })
        .unwrap();
    assert_eq!(changed["data"]["reason"], pezate_exec::ROLLBACK_UNVERIFIED);
    assert_eq!(
        changed["data"]["landing_detail"],
        pezate_exec::LOGGED_SNAPSHOT_MISMATCH
    );
    // Kept in the state, of its form.
    let saved = e.saved();
    let exec: Value = serde_json::from_str(saved.exec.as_deref().unwrap()).unwrap();
    assert_eq!(
        exec["plans"][0]["landing_detail"],
        pezate_exec::LOGGED_SNAPSHOT_MISMATCH
    );
}

/// A copy of the last `rollback_result` appended to the stopped daemon's
/// log by another writer, with the right chain (pezate_auditlog's own
/// writer): the forged event agrees with the state in every field.
fn forge_rollback_result(e: &Env) {
    let lines = e.log_lines();
    let genuine = lines
        .iter()
        .rfind(|l| l["event"] == crate::event_kind::ROLLBACK_RESULT)
        .unwrap();
    let saved = e.saved();
    let path = e.root.join("log").join(&saved.log.file);
    let mut forger =
        pezate_auditlog::Log::open(&path, &saved.log.genesis, e.opts.log_owner).unwrap();
    forger
        .append(
            genuine["ts"].as_str().unwrap(),
            crate::event_kind::ROLLBACK_RESULT,
            genuine["data"].clone(),
        )
        .unwrap();
}

/// The saved `landing_detail` of the executor's first procedure.
fn saved_landing_detail(e: &Env) -> Value {
    let exec: Value = serde_json::from_str(e.saved().exec.as_deref().unwrap()).unwrap();
    exec["plans"][0]["landing_detail"].clone()
}

/// A `rollback_result` appended while the daemon was stopped is taken in
/// at the start (`state_behind_log`) and never confirms the landing:
/// appended just before the start after the reboot, or before a start on
/// the same boot that bound it to the state. Without it, the same run
/// lands as rolled_back.
#[test]
fn after_the_reboot_a_result_logged_after_the_state_is_unverified() {
    use pezate_exec_host::systemd_actions::JobResult;
    let on = (301, "/@/.snapshots/43/snapshot");
    // Genuine: the result is covered by the state.
    let e = env("reboot-genuine");
    let sim = e.sim(JobResult::Done, "rolled_back");
    let d = reboot_after_with(&e, sim, (None, None), on, |_| {});
    assert_eq!(state_of(&d, "pp-1"), Some(State::RolledBack));
    d.stop().unwrap();
    assert_eq!(saved_landing_detail(&e), Value::Null);
    // Forged just before the start after the reboot.
    let e = env("reboot-forged");
    let sim = e.sim(JobResult::Done, "rolled_back");
    let d = reboot_after_with(&e, sim, (None, None), on, forge_rollback_result);
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    let p = list(&d).remove(0);
    assert_eq!(p.reason.as_deref(), Some(pezate_exec::ROLLBACK_UNVERIFIED));
    d.stop().unwrap();
    assert_eq!(saved_landing_detail(&e), pezate_exec::LOGGED_AFTER_STATE);
    let lines = e.log_lines();
    let behind = lines
        .iter()
        .find(|l| l["event"] == crate::event_kind::STATE_BEHIND_LOG)
        .unwrap();
    assert_eq!(behind["data"]["lines"], 1);
    let changed = lines
        .iter()
        .rfind(|l| {
            l["event"] == crate::event_kind::STATE_CHANGED && l["data"]["to"] == "needs_attention"
        })
        .unwrap();
    assert_eq!(
        changed["data"]["landing_detail"],
        pezate_exec::LOGGED_AFTER_STATE
    );
    // Forged, then a start on the same boot binds it to the state, then
    // the reboot: still refused.
    let e = env("reboot-forged-bound");
    let sim = e.sim(JobResult::Done, "rolled_back");
    e.seen.lock().unwrap().position = Some(pezate_exec::SnapshotPosition {
        default: Some("43".into()),
        booted: Some("41".into()),
    });
    let (d, _) = rollback_run(&e, sim.clone());
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
    forge_rollback_result(&e);
    let d = e.start_sim(sim.clone());
    assert_eq!(state_of(&d, "pp-1"), Some(State::AwaitingReboot));
    d.stop().unwrap();
    // The forged line is below the state's binding now.
    let forged_seq = e
        .log_lines()
        .iter()
        .rfind(|l| l["event"] == crate::event_kind::ROLLBACK_RESULT)
        .unwrap()["seq"]
        .as_u64();
    assert!(e.saved().log.last_seq > forged_seq);
    {
        let mut s = e.seen.lock().unwrap();
        s.boot += 1;
        s.position = Some(pezate_exec::SnapshotPosition {
            default: None,
            booted: None,
        });
        s.root = Some(on);
    }
    let d = e.start_sim(sim);
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    let p = list(&d).remove(0);
    assert_eq!(p.reason.as_deref(), Some(pezate_exec::ROLLBACK_UNVERIFIED));
    d.stop().unwrap();
    assert_eq!(saved_landing_detail(&e), pezate_exec::LOGGED_AFTER_STATE);
}

/// A start that finishes a rotation recorded in the state: a correctly
/// chained `rollback_result` the new file already held is treated like any
/// other line written after the state. It does not confirm the landing, and
/// the `state_behind_log` line the start logs names it.
#[test]
fn after_the_reboot_a_result_in_the_new_file_of_a_rotation_is_unverified() {
    use pezate_exec_host::systemd_actions::JobResult;
    let on = (301, "/@/.snapshots/43/snapshot");
    let e = env("reboot-rotating");
    let sim = e.sim(JobResult::Done, "rolled_back");
    let next = "audit.1.jsonl";
    let d = reboot_after_with(&e, sim, (None, None), on, |e| {
        let genuine = e
            .log_lines()
            .into_iter()
            .rfind(|l| l["event"] == crate::event_kind::ROLLBACK_RESULT)
            .unwrap();
        // The state records the rotation (step 1), and the new file
        // already holds a line that chains from the head.
        let head = e.saved().log.head;
        rotate_at_start(e, next);
        let path = e.root.join("log").join(next);
        let mut other = pezate_auditlog::Log::open(&path, &head, e.opts.log_owner).unwrap();
        other
            .append(
                genuine["ts"].as_str().unwrap(),
                crate::event_kind::ROLLBACK_RESULT,
                genuine["data"].clone(),
            )
            .unwrap();
    });
    assert_eq!(status(&d).log.file, next);
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    let p = list(&d).remove(0);
    assert_eq!(p.reason.as_deref(), Some(pezate_exec::ROLLBACK_UNVERIFIED));
    d.stop().unwrap();
    assert_eq!(saved_landing_detail(&e), pezate_exec::LOGGED_AFTER_STATE);
    let lines = log_lines(&e.root.join("log").join(next));
    assert_eq!(lines[0]["event"], crate::event_kind::ROLLBACK_RESULT);
    assert_eq!(lines[0]["seq"], 0);
    // The record carried forward comes after the line held.
    assert_eq!(lines[1]["event"], crate::event_kind::AUTO_STATE);
    let behind = lines
        .iter()
        .find(|l| l["event"] == crate::event_kind::STATE_BEHIND_LOG)
        .unwrap();
    assert_eq!(behind["data"]["lines"], 1);
    assert_eq!(behind["data"]["first_seq"], 0);
    assert_eq!(behind["data"]["last_seq"], 0);
    let seq = behind["seq"].as_u64().unwrap();
    assert!(crate::audit::state_behind_log_ranges(behind, seq)
        .iter()
        .any(|(lo, hi)| (*lo..=*hi).contains(&0)));
}

/// A line appended to the stopped daemon's log (by another writer, with
/// the right chain), for the start to take in.
fn forge_line(e: &Env) {
    let saved = e.saved();
    let path = e.root.join("log").join(&saved.log.file);
    let mut forger =
        pezate_auditlog::Log::open(&path, &saved.log.genesis, e.opts.log_owner).unwrap();
    forger
        .append(
            "2026-11-25T04:00:00Z",
            crate::event_kind::DAEMON_STOP,
            serde_json::json!({ "op": "stop" }),
        )
        .unwrap();
}

/// The first start that can read
/// the machine-id must not write the state, binding the lines it took in,
/// before `state_behind_log` names them. The crash point between the
/// machine-id step and that event is a start that fails there (the
/// factory, which runs between them): the state is left as it was, and
/// the next start still takes the line in and logs it, with its `seq`.
#[test]
fn the_machine_id_record_never_binds_lines_before_state_behind_log() {
    let e = env("mid-behind");
    // A first start with no machine-id: none recorded.
    e.start().stop().unwrap();
    let before = e.saved();
    assert_eq!(before.machine_id_sha256, None);
    forge_line(&e);
    std::fs::write(
        &e.opts.machine_id_file,
        "0123456789abcdef0123456789abcdef\n",
    )
    .unwrap();
    // Stops after the machine-id step, before `state_behind_log`.
    let r = start::<Fake, _>(e.opts.clone(), |_, _| {
        Err(crate::StartError::new("crash_here"))
    });
    assert!(r.is_err());
    let after = e.saved();
    assert_eq!(after.log.last_seq, before.log.last_seq);
    assert_eq!(after.machine_id_sha256, None);
    // The next start takes the line in, names it, then records the hash.
    e.start().stop().unwrap();
    let forged = before.log.last_seq.map_or(0, |s| s + 1);
    let lines = e.log_lines();
    let behind = lines
        .iter()
        .find(|l| l["event"] == crate::event_kind::STATE_BEHIND_LOG)
        .unwrap();
    assert_eq!(behind["data"]["lines"], 1);
    assert_eq!(behind["data"]["first_seq"], forged);
    assert_eq!(behind["data"]["last_seq"], forged);
    assert_eq!(behind["seq"], forged + 1);
    assert!(e.saved().machine_id_sha256.is_some());
}

/// The same crash point as
/// above (a start that fails between the machine-id step and
/// `state_behind_log`), with a `rollback_result` as the line taken in.
/// The failed start binds nothing; the start after the reboot takes the
/// line in and the landing is `logged_after_state`, also in the status
/// answer.
#[test]
fn a_result_taken_in_after_the_machine_id_crash_point_is_unverified() {
    use pezate_exec_host::systemd_actions::JobResult;
    let on = (301, "/@/.snapshots/43/snapshot");
    let e = env("reboot-mid-crash");
    let sim = e.sim(JobResult::Done, "rolled_back");
    let d = reboot_after_with(&e, sim, (None, None), on, |e| {
        let before = e.saved();
        assert_eq!(before.machine_id_sha256, None);
        forge_rollback_result(e);
        std::fs::write(
            &e.opts.machine_id_file,
            "0123456789abcdef0123456789abcdef\n",
        )
        .unwrap();
        let r = start::<Fake, _>(e.opts.clone(), |_, _| {
            Err(crate::StartError::new("crash_here"))
        });
        assert!(r.is_err());
        let after = e.saved();
        assert_eq!(after.log.last_seq, before.log.last_seq);
        assert_eq!(after.machine_id_sha256, None);
    });
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    let p = list(&d).remove(0);
    assert_eq!(p.reason.as_deref(), Some(pezate_exec::ROLLBACK_UNVERIFIED));
    assert_eq!(
        p.landing_detail.as_deref(),
        Some(pezate_exec::LOGGED_AFTER_STATE)
    );
    let p = status(&d).plans.remove(0);
    assert_eq!(
        p.landing_detail.as_deref(),
        Some(pezate_exec::LOGGED_AFTER_STATE)
    );
    d.stop().unwrap();
    assert_eq!(saved_landing_detail(&e), pezate_exec::LOGGED_AFTER_STATE);
    let lines = e.log_lines();
    let behind = lines
        .iter()
        .find(|l| l["event"] == crate::event_kind::STATE_BEHIND_LOG)
        .unwrap();
    assert_eq!(behind["data"]["lines"], 1);
    assert!(e.saved().machine_id_sha256.is_some());
}

#[test]
fn after_the_reboot_the_helpers_subvolume_id_decides() {
    use pezate_exec_host::systemd_actions::JobResult;
    // `/` the top level before (form A): snapper names nothing after the
    // reboot. The ID the helper wrote in its result is recorded and must
    // be the `subvolid=` of `/`.
    let on = (301, "/.snapshots/43/snapshot");
    for (id, root, state, reason) in [
        (Some(301), on, State::RolledBack, "fake_failure"),
        (
            Some(301),
            (302, "/.snapshots/44/snapshot"),
            State::NeedsAttention,
            pezate_exec::ROLLBACK_NOT_BOOTED,
        ),
        (
            None,
            on,
            State::NeedsAttention,
            pezate_exec::ROLLBACK_UNVERIFIED,
        ),
    ] {
        let e = env("reboot-form-a");
        e.seen.lock().unwrap().root = Some((5, "/"));
        let mut sim = e.sim(JobResult::Done, "rolled_back");
        sim.new_default_id = id;
        let d = reboot_after(&e, sim, (None, None), root);
        assert_eq!(state_of(&d, "pp-1"), Some(state), "{id:?} {root:?}");
        let p = list(&d).remove(0);
        assert_eq!(p.reason.as_deref(), Some(reason), "{id:?} {root:?}");
        // The helper's ID is in the audit event of its result.
        let lines = e.log_lines();
        let ev = lines
            .iter()
            .find(|l| l["event"] == "rollback_result")
            .unwrap();
        assert_eq!(ev["data"].get("new_default_id").and_then(Value::as_u64), id);
        d.stop().unwrap();
    }
}

#[test]
fn after_the_reboot_a_wrong_default_needs_attention() {
    for (after, code) in [
        (
            (Some("44"), Some("43")),
            pezate_exec::ROLLBACK_DEFAULT_MISMATCH,
        ),
        ((Some("43"), Some("41")), pezate_exec::ROLLBACK_NOT_BOOTED),
    ] {
        let e = env("reboot-bad");
        let d = reboot_after_rollback(&e, after);
        assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
        let p = list(&d).remove(0);
        assert_eq!(p.reason.as_deref(), Some(code));
        assert_eq!(p.rollback.as_deref(), Some(code));
        let st = status(&d);
        assert!(st.paused);
        assert!(st.warnings.is_empty(), "{:?}", st.warnings);
        let lines = e.log_lines();
        let pos: Vec<&Value> = lines
            .iter()
            .filter(|l| l["event"] == crate::event_kind::SNAPSHOT_POSITION)
            .collect();
        // Once right after the switch, once after the reboot.
        assert_eq!(pos.len(), 2, "{pos:?}");
        assert_eq!(pos[0]["data"]["default"], "43");
        assert_eq!(pos[1]["data"]["op"], "restore");
        assert_eq!(pos[1]["data"]["default"], after.0.unwrap());
        assert!(lines.iter().any(|l| l["event"] == "state_changed"
            && l["data"]["op"] == "restore"
            && l["data"]["from"] == "awaiting_reboot"
            && l["data"]["to"] == "needs_attention"
            && l["data"]["reason"] == code));
        // Never a second rollback.
        let starts = e
            .seen
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|l| l.starts_with("start "))
            .count();
        assert_eq!(starts, 1);
        d.stop().unwrap();
    }
}

#[test]
fn rolled_back_warns_only_when_removed_keys_came_back() {
    let w = pezate_ipc::warning::SIGNER_KEYS_MAY_HAVE_REVERTED.to_string();
    let e = env("reboot-ok");
    let extra = e.root.join("etc/signers.d/k1.pub");
    // Rolled back, keys never changed: no warning.
    let d = reboot_after_rollback(&e, (Some("43"), Some("43")));
    assert_eq!(state_of(&d, "pp-1"), Some(State::RolledBack));
    let p = list(&d).remove(0);
    assert_eq!(p.reason.as_deref(), Some("fake_failure"));
    assert_eq!(p.rollback.as_deref(), Some("rolled_back"));
    assert!(status(&d).warnings.is_empty());
    assert!(status(&d).paused, "a person resumes");
    assert!(e.log_lines().iter().any(|l| l["event"] == "state_changed"
        && l["data"]["from"] == "awaiting_reboot"
        && l["data"]["to"] == "rolled_back"));
    let at_snapshot = e
        .log_lines()
        .iter()
        .find(|l| l["event"] == "daemon_start")
        .unwrap()["data"]["signers_hash"]
        .clone();
    assert!(plan::is_sha256(at_snapshot.as_str().unwrap()));
    d.stop().unwrap();
    let put_extra = || {
        std::fs::write(&extra, Key::new(9).public()).unwrap();
        std::fs::set_permissions(&extra, std::fs::Permissions::from_mode(0o644)).unwrap();
    };
    // A start with other keys than at the snapshot: no warning.
    put_extra();
    let d = e.start();
    assert!(status(&d).warnings.is_empty());
    d.stop().unwrap();
    // The keys of the snapshot again (as a rollback brings back a removed
    // key): warning.
    std::fs::remove_file(&extra).unwrap();
    let d = e.start();
    assert_eq!(status(&d).warnings, std::slice::from_ref(&w));
    d.stop().unwrap();
    // Changed again: cleared.
    put_extra();
    let d = e.start();
    assert!(status(&d).warnings.is_empty());
    d.stop().unwrap();
}

#[test]
fn the_helpers_new_default_must_be_the_default() {
    use pezate_exec_host::systemd_actions::JobResult;
    for new_default in [None, Some(44)] {
        let e = env("newdef");
        let mut sim = e.sim(JobResult::Done, "rolled_back");
        sim.new_default = new_default;
        // The helper writes the ID only with the snapshot it is the ID of.
        sim.new_default_id = new_default.and(sim.new_default_id);
        let (d, lines) = rollback_run(&e, sim);
        assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
        let p = list(&d).remove(0);
        assert_eq!(
            p.reason.as_deref(),
            Some(pezate_exec::ROLLBACK_TARGET_UNKNOWN),
            "{new_default:?}"
        );
        assert_eq!(p.failure.as_deref(), Some("fake_failure"));
        assert!(status(&d).paused);
        let ev = lines
            .iter()
            .find(|l| l["event"] == "rollback_result")
            .unwrap();
        assert_eq!(ev["data"]["code"], "rolled_back");
        assert_eq!(
            ev["data"].get("new_default").and_then(Value::as_u64),
            new_default.map(u64::from)
        );
        d.stop().unwrap();
    }
}

#[test]
fn placement_is_checked_again_when_an_approval_comes() {
    let e = env("place-again");
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    let count = |e: &Env| {
        e.log_lines()
            .iter()
            .filter(|l| l["event"] == crate::event_kind::STATE_PLACEMENT)
            .count()
    };
    assert_eq!(count(&e), 1);
    e.seen.lock().unwrap().inside.push(e.opts.state_dir.clone());
    let err = try_approve(&d, &e.key, "pp-1").unwrap_err();
    assert_eq!(err.code, pezate_exec::STATE_INSIDE_SNAPSHOT);
    assert_eq!(state_of(&d, "pp-1"), Some(State::Pending));
    assert_eq!(status(&d).warnings, [pezate_exec::STATE_INSIDE_SNAPSHOT]);
    assert_eq!(count(&e), 2);
    let ev = placement_event(&e);
    assert_eq!(ev["op"], "request");
    assert_eq!(ev["state"], "inside_root");
    // Unchanged: refused again, not logged again.
    assert!(try_approve(&d, &e.key, "pp-1").is_err());
    assert_eq!(count(&e), 2);
    // Moved back: still refused until a restart.
    e.seen.lock().unwrap().inside.clear();
    let err = try_approve(&d, &e.key, "pp-1").unwrap_err();
    assert_eq!(err.code, pezate_exec::STATE_INSIDE_SNAPSHOT);
    assert_eq!(count(&e), 3);
    d.stop().unwrap();
    let d = e.start();
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    d.stop().unwrap();
}

#[test]
fn the_apply_report_goes_to_the_audit_log() {
    use pezate_exec_host::pk_apply::{ApplyReport, Outcome};
    use pezate_exec_host::unit_links::{ChangeKind, LinkChange};
    let e = env("apply-report");
    e.seen.lock().unwrap().apply_report = Some(ApplyReport {
        outcome: Outcome {
            result: Ok(()),
            started: true,
            settled: true,
            cancel_asked: false,
            packages_seen: 4,
            restart: Some("system"),
            settle_wait: None,
        },
        unit_scan: Ok(()),
        unit_changes: vec![LinkChange {
            path: "/etc/systemd/system/multi-user.target.wants/newd.service".into(),
            kind: ChangeKind::Added,
            what: "enablement",
            before: None,
            after: Some("link:/usr/lib/systemd/system/newd.service".into()),
        }],
        unit_changes_total: 1,
    });
    let d = e.start();
    submit(&d, "pp-1", "openssl");
    assert_eq!(approve(&d, &e.key, "pp-1"), State::Approved);
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();
    let lines = e.log_lines();
    let got: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|l| l["event"] == crate::event_kind::PACKAGE_APPLY_RESULT)
        .collect();
    assert_eq!(got.len(), 1);
    let data = &got[0]["data"];
    assert_eq!(data["code"], "ok");
    assert_eq!(data["restart"], "system");
    assert_eq!(data["packages_seen"], 4);
    assert_eq!(data["unit_scan"], "ok");
    assert_eq!(data["unit_changes_total"], 1);
    assert_eq!(
        data["unit_changes"],
        serde_json::json!([{
            "path": "/etc/systemd/system/multi-user.target.wants/newd.service",
            "change": "added",
            "what": "enablement",
            "after": "link:/usr/lib/systemd/system/newd.service"
        }])
    );
    assert!(pezate_plan_model::is_sha256(
        data["plan_hash"].as_str().unwrap()
    ));
    // Before the package state is read back and the plan moves on.
    let at = lines
        .iter()
        .position(|l| l["event"] == crate::event_kind::PACKAGE_APPLY_RESULT)
        .unwrap();
    let verifying = lines
        .iter()
        .position(|l| {
            l["event"] == crate::event_kind::STATE_CHANGED && l["data"]["to"] == "verifying"
        })
        .unwrap();
    assert!(at < verifying);
}

/// A failed apply PackageKit never said had finished (a cancel not
/// confirmed in time).
fn unsettled_report() -> pezate_exec_host::pk_apply::ApplyReport {
    use pezate_exec_host::packagekit::PkError;
    use pezate_exec_host::pk_apply::{ApplyReport, Outcome};
    ApplyReport {
        outcome: Outcome {
            result: Err(PkError {
                code: "apply_timeout",
            }),
            started: true,
            settled: false,
            cancel_asked: true,
            packages_seen: 1,
            restart: None,
            settle_wait: None,
        },
        unit_scan: Ok(()),
        unit_changes: vec![],
        unit_changes_total: 0,
    }
}

/// The record of a success has the same fields as before the wait for
/// the locks after a failed finish; that wait shows only after one.
#[test]
fn the_apply_record_shows_the_settle_wait_only_after_a_failed_finish() {
    use pezate_exec_host::packagekit::PkError;
    use pezate_exec_host::pk_apply::{ApplyReport, Outcome, SETTLE_FREE, SETTLE_WAIT_TIMEOUT};
    let report = |result, settled, settle_wait| ApplyReport {
        outcome: Outcome {
            result,
            started: true,
            settled,
            cancel_asked: true,
            packages_seen: 1,
            restart: None,
            settle_wait,
        },
        unit_scan: Ok(()),
        unit_changes: vec![],
        unit_changes_total: 0,
    };
    let ok = crate::dhost::apply_fields(&report(Ok(()), true, None));
    let keys: Vec<&str> = ok.keys().map(String::as_str).collect();
    let mut want = vec![
        "cancel_asked",
        "code",
        "packages_seen",
        "settled",
        "started",
        "unit_changes",
        "unit_changes_total",
        "unit_scan",
    ];
    want.sort_unstable();
    let mut keys = keys;
    keys.sort_unstable();
    assert_eq!(keys, want);
    let cancelled = || {
        Err(PkError {
            code: "apply_cancelled",
        })
    };
    let free = crate::dhost::apply_fields(&report(cancelled(), true, Some(SETTLE_FREE)));
    assert_eq!(free["settled"], true);
    assert_eq!(free["settle_wait"], "free");
    let held = crate::dhost::apply_fields(&report(cancelled(), false, Some(SETTLE_WAIT_TIMEOUT)));
    assert_eq!(held["code"], "apply_cancelled");
    assert_eq!(held["settled"], false);
    assert_eq!(held["settle_wait"], "apply_settle_timeout");
}

/// A cancel PackageKit said had finished while a lock stayed held past
/// the host's wait: unsettled, so the executor waits again before it
/// reads back and rolls back, as for one never said finished.
#[test]
fn a_settle_timeout_still_waits_before_the_rollback() {
    use pezate_exec_host::packagekit::PkError;
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("pm-wait-settle");
    let mut r = unsettled_report();
    r.outcome.result = Err(PkError {
        code: "apply_cancelled",
    });
    r.outcome.settle_wait = Some(pezate_exec_host::pk_apply::SETTLE_WAIT_TIMEOUT);
    e.seen.lock().unwrap().apply_report = Some(r);
    let (d, lines) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    d.stop().unwrap();
    assert_eq!(state_of_lines(&lines, "rolling_back"), 1);
    let waits = wait_events(&lines);
    assert_eq!(waits.len(), 1, "{lines:?}");
    assert_eq!(waits[0]["result"], pezate_exec::PACKAGE_MANAGER_FREE);
    let applied: Vec<&Value> = lines
        .iter()
        .filter(|l| l["event"] == crate::event_kind::PACKAGE_APPLY_RESULT)
        .map(|l| &l["data"])
        .collect();
    assert_eq!(applied.len(), 1);
    assert_eq!(applied[0]["settle_wait"], "apply_settle_timeout");
    assert_eq!(applied[0]["settled"], false);
}

fn wait_events(lines: &[Value]) -> Vec<&Value> {
    lines
        .iter()
        .filter(|l| l["event"] == crate::event_kind::PACKAGE_MANAGER_WAIT)
        .map(|l| &l["data"])
        .collect()
}

#[test]
fn an_unsettled_apply_waits_for_the_package_manager_then_rolls_back() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("pm-wait-free");
    e.seen.lock().unwrap().apply_report = Some(unsettled_report());
    let (d, lines) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    d.stop().unwrap();
    assert_eq!(state_of_lines(&lines, "rolling_back"), 1);
    let waits = wait_events(&lines);
    assert_eq!(waits.len(), 1, "{lines:?}");
    assert_eq!(waits[0]["result"], pezate_exec::PACKAGE_MANAGER_FREE);
    assert_eq!(waits[0]["after"], "fake_failure");
    assert_eq!(waits[0]["polls"], 1);
    assert!(pezate_plan_model::is_sha256(
        waits[0]["plan_hash"].as_str().unwrap()
    ));
    // After the apply's report, before the rollback.
    let at = |kind: &str| {
        lines
            .iter()
            .position(|l| l["event"] == kind)
            .unwrap_or(usize::MAX)
    };
    assert!(
        at(crate::event_kind::PACKAGE_APPLY_RESULT) < at(crate::event_kind::PACKAGE_MANAGER_WAIT)
    );
    assert!(at(crate::event_kind::PACKAGE_MANAGER_WAIT) < at(crate::event_kind::ROLLBACK_RESULT));
}

#[test]
fn a_package_manager_still_busy_stops_the_automatic_rollback() {
    use pezate_exec_host::systemd_actions::JobResult;
    let e = env("pm-wait-busy");
    {
        let mut s = e.seen.lock().unwrap();
        s.apply_report = Some(unsettled_report());
        s.busy_after_failed_apply = true;
    }
    let (d, lines) = rollback_run(&e, e.sim(JobResult::Done, "rolled_back"));
    assert_eq!(state_of(&d, "pp-1"), Some(State::NeedsAttention));
    d.stop().unwrap();
    assert!(
        !e.seen
            .lock()
            .unwrap()
            .log
            .iter()
            .any(|l| l.starts_with("rollback")),
        "no rollback started"
    );
    assert!(!lines
        .iter()
        .any(|l| l["event"] == crate::event_kind::ROLLBACK_RESULT));
    let waits = wait_events(&lines);
    assert_eq!(waits.len(), 1);
    assert_eq!(
        waits[0]["result"],
        pezate_exec::ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT
    );
    assert_eq!(waits[0]["waited_secs"], pezate_exec::ROLLBACK_WAIT_SECS);
    assert!(lines
        .iter()
        .any(|l| l["event"] == crate::event_kind::STATE_CHANGED
            && l["data"]["to"] == "needs_attention"
            && l["data"]["reason"] == pezate_exec::ROLLBACK_WAITING_PACKAGE_MANAGER_TIMEOUT
            && l["data"]["failure"] == "fake_failure"));
}

/// How many `state_changed` lines go to `to`.
fn state_of_lines(lines: &[Value], to: &str) -> usize {
    lines
        .iter()
        .filter(|l| l["event"] == crate::event_kind::STATE_CHANGED && l["data"]["to"] == to)
        .count()
}

/// `--busy` on the state a real daemon writes: idle at first and with a
/// plan pending, busy while it runs (the daemon still up), idle once done
/// and the daemon stopped.
#[test]
fn busy_reads_the_daemons_own_state() {
    use crate::busy::{answer, read, Answer};
    let e = env("busy-real");
    let dir = e.opts.state_dir.clone();
    let mine = || Ok(me().0);
    let now = || answer(&read(&dir, mine).unwrap().unwrap());
    let gate = Arc::new(Gate::default());
    let d = e.start_with(Some(gate.clone())).unwrap();
    assert_eq!(now(), Answer::Idle);
    submit(&d, "pp-1", "openssl");
    assert_eq!(now(), Answer::Idle);
    approve(&d, &e.key, "pp-1");
    {
        let mut entered = gate.entered.lock().unwrap();
        let t = Instant::now();
        while !*entered {
            assert!(t.elapsed() < PATIENCE, "timed out: run entered apply");
            entered = gate
                .cv
                .wait_timeout(entered, Duration::from_millis(100))
                .unwrap()
                .0;
        }
    }
    assert_eq!(now().line(), "busy pp-1 running");
    assert_eq!(now().exit_code(), 1);
    *gate.released.lock().unwrap() = true;
    gate.cv.notify_all();
    wait_done(&e, &d, &["pp-1"]);
    d.stop().unwrap();
    assert_eq!(now(), Answer::Idle);
}

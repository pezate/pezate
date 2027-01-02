// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The machine side in production: [`RealHost`] with the D-Bus clients
//! that exist so far.
//!
//! - Resolving upgrades: PackageKit, read-only (`Resolve` and a `SIMULATE`
//!   update), then the facts about locally rebuilt packages measured from
//!   apt's lists and dpkg's `md5sums` ([`pezate_exec_host::custom`]).
//! - Snapshots: snapper `CreateSingleSnapshot`, read back and checked.
//! - `unit_active` and `unit_inactive` checks: the read-only systemd
//!   client inside [`RealHost`] (`unit_inactive` resolves the name with
//!   `LoadUnit`; a pass with marks is logged as `check_marks`).
//! - The default health checks' facts: [`RealHost`] (dpkg file lists,
//!   systemd, `/proc/net`, and the health-check definitions read afresh
//!   from the configuration directory).
//!
//! - Rollback: the root helper `pezate-rollback@<plan_id>.service`,
//!   started over D-Bus and its result file read back (see
//!   [`crate::rollback`]).
//!
//! - Applying packages: PackageKit `UpdatePackages` with only-trusted, on
//!   exactly the package_ids the check just before running (V2)
//!   simulated, with the installed versions taken from that check's one
//!   read of the package state ([`pezate_exec_host::pk_apply`]). The unit
//!   directories in `/etc` are walked before and after, and the
//!   difference is reported for the audit log ([`Inner::take_apply_report`]).
//!
//! - Unit steps: restart, reload and stop over systemd's D-Bus API
//!   ([`pezate_exec_host::systemd::Systemd::unit_action`]: `LoadUnit`
//!   with the alias, `no_such_unit` and `unit_not_loaded` checks, then the
//!   job, queued with mode `fail` so that it never cancels jobs already
//!   queued for other units, and its `JobRemoved`, within
//!   [`pezate_exec_host::systemd_actions::DEFAULT_DEADLINE`]; a stop also
//!   reads its unit's own signals, and one seen to end `failed` is marked
//!   `unit_stopped_failed` and logged as `check_marks`, without changing
//!   the step's verdict). Before any
//!   call, [`check_unit_step`] refuses enable and disable
//!   (`unit_action_not_in_level_a`: Level-B only, as the plan model says) and every
//!   unit on the shared list of `pezate-unit-policy`, refused and
//!   never-start units alike (`unit_refused`), and a stop of a
//!   protected-stop unit (`stop_of_protected_unit`, the list of
//!   `pezate_unit_policy::PROTECTED_STOP_UNITS`, as at V1 and V2). polkit
//!   then grants only these
//!   verbs, and only on units in `allow.units`, stop only on those that
//!   are not protected-stop units
//!   (`packaging/polkit-1/pezate-config.rules.in`). Only the code of a
//!   failure is passed on, never D-Bus text.
//!
//!   Two limits to know. `StopUnit` also stops the units that have
//!   `Requires=` or `BindsTo=` on the stopped unit (systemd.unit(5)); only
//!   the named unit is checked here, and a check of its `RequiredBy` and
//!   `BoundBy` against the same list is planned (todo). And when the
//!   deadline passes (`deadline_exceeded`), the job may still be running in
//!   systemd: the executor then rolls back, and the job can overlap the
//!   rollback.
//! - `config_test` checks: [`RealHost`] starts the profile's health-check
//!   unit (the profile name is the only input).
//!
//! Not done, and refused with `not_implemented` (never pretended): holds
//! (their design is open). A refused step makes the executor roll back
//! (or, with `[rollback] mode = "manual"`, leave it for a person).

use std::cell::RefCell;
use std::path::PathBuf;

use pezate_exec::{
    Definitions, FileInfo, Host, HostError, Packages, Placement, Resolution, Rollback,
    SnapshotPosition,
};
use pezate_exec_host::custom::CustomCheck;
use pezate_exec_host::fs::Fs;
use pezate_exec_host::host::{HealthcheckSource, RealHost, DPKG_STATUS};
use pezate_exec_host::packagekit::{PackageKit, Prepared};
use pezate_exec_host::pk_apply::{take_matching, ApplyReport, APPLY_DEADLINE};
use pezate_exec_host::snapper::{
    Cleanup, Snapper, SnapperSettings, SnapshotBackend, SnapshotNumber,
};
use pezate_exec_host::state::StateFile;
use pezate_exec_host::systemd::{Systemd, SystemdError};
use pezate_exec_host::systemd_actions::{check_action_unit, StopEnd, DEFAULT_DEADLINE};
use pezate_exec_host::unit_links::UNIT_DIRS;
use pezate_plan_model::{CheckStep, UnitAction};

use crate::audit::STATE_NAME;
use crate::codes::StartError;
use crate::dhost::Inner;
use crate::server::Options;

/// Least free space on `/` to take a snapshot.
pub const MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;

fn no(code: &'static str) -> HostError {
    HostError { code }
}

/// Check a unit step before anything is sent to systemd.
///
/// - Enable and disable are refused (`unit_action_not_in_level_a`): they are
///   Level-B only, and the plan model refuses them already; this is the
///   executor's own guard.
/// - The name must be a unit name for an action
///   ([`check_action_unit`]: the plan model's rule, no bare template).
/// - A unit on the shared list (`pezate-unit-policy`) is refused
///   (`unit_refused`, the code the configuration uses): a refused unit
///   (logging, permission checks, rollback, pezate's own units, any
///   `systemd-*`), and a never-start unit (a root shell, emergency and
///   rescue, every target), whatever the verb. The list is compared
///   without regard to ASCII case: systemd's names are case-sensitive, so
///   `DBUS.service` is another unit, but such a near-miss is refused
///   rather than acted on. The instance does not count:
///   `app@dbus.service` is an instance of `app@.service`.
/// - A stop of a protected-stop unit is refused
///   ([`pezate_exec::STOP_OF_PROTECTED_UNIT`],
///   `pezate_unit_policy::is_protected_stop_unit`: remote and console
///   entry, the network, the firewall, cloud agents, pezate and what it
///   stands on); V1 and V2 refuse it already, this is the last guard.
///   Restart and reload of these units pass.
pub fn check_unit_step(action: UnitAction, name: &str) -> Result<(), HostError> {
    match action {
        UnitAction::Restart | UnitAction::Reload | UnitAction::Stop => {}
        UnitAction::Enable | UnitAction::Disable => return Err(no("unit_action_not_in_level_a")),
    }
    check_action_unit(name).map_err(|e| no(e.code))?;
    let lower = name.to_ascii_lowercase();
    if pezate_unit_policy::is_refused_unit(&lower)
        || pezate_unit_policy::is_never_start_unit(&lower)
    {
        return Err(no("unit_refused"));
    }
    if action == UnitAction::Stop && pezate_unit_policy::is_protected_stop_unit(name) {
        return Err(no(pezate_exec::STOP_OF_PROTECTED_UNIT));
    }
    Ok(())
}

/// Runs a checked unit action on systemd.
pub trait UnitActions {
    /// Restart, reload or stop `unit` and wait for the job.
    fn act(&mut self, action: UnitAction, unit: &str) -> Result<(), SystemdError>;
    /// How the last stop's unit was seen to end, from its own signals
    /// ([`pezate_exec_host::systemd_actions::StopWatch`]); taken once.
    /// `None` when not seen, or not a stop.
    fn take_stop_end(&mut self) -> Option<StopEnd> {
        None
    }
}

/// One connection to systemd that can run a unit action.
pub trait UnitConn {
    /// Restart, reload or stop `unit` and wait for the job.
    fn unit_action(&mut self, action: UnitAction, unit: &str) -> Result<(), SystemdError>;
    /// [`UnitConn::unit_action`], with how a stopped unit was seen to end
    /// ([`StopEnd`]), when it was. The default sees nothing.
    fn unit_action_seen(
        &mut self,
        action: UnitAction,
        unit: &str,
    ) -> Result<Option<StopEnd>, SystemdError> {
        self.unit_action(action, unit).map(|()| None)
    }
}

impl UnitConn for Systemd {
    fn unit_action(&mut self, action: UnitAction, unit: &str) -> Result<(), SystemdError> {
        self.unit_action_seen(action, unit).map(|_| ())
    }
    fn unit_action_seen(
        &mut self,
        action: UnitAction,
        unit: &str,
    ) -> Result<Option<StopEnd>, SystemdError> {
        // `ActiveState` after a restart or reload is not judged here; the
        // checks after the step decide.
        Systemd::unit_action(self, action, unit, DEFAULT_DEADLINE).map(|o| o.stop_end)
    }
}

/// Unit actions over a connection made on first use and dropped after any
/// error.
#[derive(Debug)]
pub struct Units<C> {
    conn: Option<C>,
    connect: fn() -> Result<C, SystemdError>,
    /// What the last stop's signals said, until taken.
    stop_end: Option<StopEnd>,
}

/// The real one: systemd over the system bus.
pub type SystemdUnits = Units<Systemd>;

impl Default for SystemdUnits {
    fn default() -> SystemdUnits {
        Units::new(Systemd::connect)
    }
}

impl<C> Units<C> {
    /// Connect with `connect` on first use.
    pub fn new(connect: fn() -> Result<C, SystemdError>) -> Units<C> {
        Units {
            conn: None,
            connect,
            stop_end: None,
        }
    }

    /// Whether a connection is kept for the next step.
    pub fn connected(&self) -> bool {
        self.conn.is_some()
    }
}

impl<C: UnitConn> UnitActions for Units<C> {
    fn act(&mut self, action: UnitAction, unit: &str) -> Result<(), SystemdError> {
        self.stop_end = None;
        if self.conn.is_none() {
            self.conn = Some((self.connect)()?);
        }
        let s = self.conn.as_mut().ok_or(SystemdError {
            code: "bus_unavailable",
        })?;
        match s.unit_action_seen(action, unit) {
            Ok(seen) => {
                self.stop_end = seen;
                Ok(())
            }
            Err(e) => {
                // A fresh connection for the next step: after a timeout or
                // a change of systemd's owner this one may be stale.
                self.conn = None;
                Err(e)
            }
        }
    }
    fn take_stop_end(&mut self) -> Option<StopEnd> {
        self.stop_end.take()
    }
}

/// A unit step: [`check_unit_step`], then the action, its error reduced to
/// the stable code. The action is never reached for a refused step.
pub fn unit_step(
    runner: &mut dyn UnitActions,
    action: UnitAction,
    name: &str,
) -> Result<(), HostError> {
    check_unit_step(action, name)?;
    runner.act(action, name).map_err(|e| no(e.code))
}

/// The production host.
pub struct DbusHost {
    real: RealHost,
    pk: RefCell<Option<PackageKit>>,
    /// Which upgrades the last simulation that failed with
    /// `target_not_available` found no candidate for
    /// ([`PackageKit::not_offered`]): indexes in its request, taken once
    /// ([`Host::targets_not_available`]). Empty after any other outcome.
    not_offered: std::cell::Cell<Vec<usize>>,
    /// What the last check before running (V2) simulated, for the apply
    /// that follows it; taken once.
    prepared: RefCell<Option<Prepared>>,
    /// What the last apply did, for the audit log; taken once.
    apply_report: Option<ApplyReport>,
    /// The unit directories walked around an apply.
    unit_dirs: Vec<PathBuf>,
    snapper: Option<Snapper>,
    snapper_settings: SnapperSettings,
    plan: Option<String>,
    starter: crate::rollback::SystemdStarter,
    /// systemd for `check` (the timers and the two fixed units); connects
    /// on first use.
    fixed: Option<pezate_exec_host::systemd::Systemd>,
    units: SystemdUnits,
    results: crate::rollback::ResultPlace,
    report: Option<crate::rollback::Report>,
    /// The `new_default` of the last successful rollback's result.
    last_target: Option<u32>,
    /// Its `new_default_id`, taken only with `last_target`.
    last_target_id: Option<u64>,
    /// The `left_behind` and `left_behind_unread` of the last rollback's
    /// result, taken only when it ended in `rollback_outcome_unknown`.
    last_left_behind: (Option<Vec<u32>>, Option<&'static str>),
    /// The diff backup's input and result directories.
    diff_place: crate::diff_io::DiffPlace,
    diff_starter: crate::diff_io::SystemdDiffStarter,
}

/// The judge of whether a package holds data on the real host, for
/// [`crate::Options::data_judge`]: it reads dpkg's status file and file
/// lists (root's), `/`, `/etc/passwd` and systemd over the system bus,
/// as the user the daemon runs as
/// ([`pezate_exec_host::data_judge::HostDataJudge`]). Nothing here can
/// be chosen from outside the code.
pub fn host_data_judge() -> Box<dyn pezate_exec::data_judge::DataJudge> {
    Box::new(pezate_exec_host::data_judge::HostDataJudge::new(
        PathBuf::from(DPKG_STATUS),
        PathBuf::from(pezate_exec_host::pkg_units::DPKG_INFO),
        0,
    ))
}

/// The placement rule for `dir` on this machine (below `/`, the boot
/// configuration's files owned by root), for
/// [`crate::Options::placement_probe`].
pub fn placement_probe(dir: &std::path::Path) -> Result<(), &'static str> {
    let path = dir.to_str().ok_or(pezate_exec::PLACE_STAT_FAILED)?;
    pezate_exec_host::placement::measure_dir(std::path::Path::new("/"), path, 0)
}

/// Make the production host: open the filesystem view at `/` and prepare
/// the D-Bus clients (they connect on first use).
pub fn factory(o: &Options, cfg: &pezate_config::Config) -> Result<DbusHost, StartError> {
    let fs = Fs::open("/", vec!["/".to_string()], 0)
        .map_err(|e| StartError::with("fs_open_failed", e.code))?;
    let state = StateFile::new(&o.state_dir, STATE_NAME, o.state_owner)
        .map_err(|_| StartError::new("state_unreadable"))?;
    let mut real = RealHost::new(fs, state, PathBuf::from(DPKG_STATUS), 0);
    // Locally rebuilt packages are told apart on every resolution, with
    // the ledger of versions seen in the executor's state directory.
    real.set_custom_check(CustomCheck::system(
        cfg.repositories.official.clone(),
        &o.state_dir,
        o.state_owner,
    ));
    // Which unit each config_test profile runs in (network or not).
    real.set_healthcheck_profiles(cfg.healthcheck.profiles.clone());
    // How long a unit_inactive check waits for a unit still stopping.
    real.set_settle(cfg.healthcheck.settle);
    // The health-check definitions, read from disk at every baseline and
    // check, as the daemon reads its configuration; the profiles below it,
    // as the launcher reads them.
    real.set_healthcheck_source(HealthcheckSource {
        config_dir: o
            .config_dir
            .to_str()
            .ok_or(StartError::new("config_invalid"))?
            .to_string(),
        config_name: o.config_name.clone(),
        config_owner: o.config_owner,
        config_group: o.config_group,
        profile_dir: o.config_dir.join("healthcheck.d"),
        profile_owner: o.config_owner,
    });
    let snapper_settings = SnapperSettings {
        config: cfg.snapshot.config.clone(),
        mount: PathBuf::from("/"),
        min_free_bytes: MIN_FREE_BYTES,
        // Kept until deleted: retention is not written yet, and deleting
        // the snapshot a rollback needs is worse than using disk.
        cleanup: Cleanup::None,
        expected_uid: o.state_owner,
    };
    pezate_exec_host::snapper::check_settings(&snapper_settings)
        .map_err(|e| StartError::with("host_failed", e.code))?;
    Ok(DbusHost {
        real,
        pk: RefCell::new(None),
        not_offered: std::cell::Cell::new(Vec::new()),
        prepared: RefCell::new(None),
        apply_report: None,
        unit_dirs: UNIT_DIRS.iter().map(PathBuf::from).collect(),
        snapper: None,
        snapper_settings,
        plan: None,
        starter: crate::rollback::SystemdStarter::default(),
        fixed: None,
        units: SystemdUnits::default(),
        // Written by the helper: root, group the executor's gid.
        results: crate::rollback::ResultPlace {
            dir: crate::rollback::result_dir(&o.state_dir),
            owner: 0,
            group: crate::env::my_gid()?,
        },
        report: None,
        last_target: None,
        last_target_id: None,
        last_left_behind: (None, None),
        // Results written by the helper: root, group the executor's gid.
        diff_place: crate::diff_io::DiffPlace::below(&o.state_dir, crate::env::my_gid()?),
        diff_starter: crate::diff_io::SystemdDiffStarter::default(),
    })
}

impl Inner for DbusHost {
    fn set_plan(&mut self, plan_id: Option<&str>) {
        self.plan = plan_id.map(str::to_string);
    }
    fn take_rollback_report(&mut self) -> Option<crate::rollback::Report> {
        self.report.take()
    }
    fn take_apply_report(&mut self) -> Option<ApplyReport> {
        self.apply_report.take()
    }
    fn take_check_report(&mut self) -> Option<pezate_exec_host::host::CheckReport> {
        self.real.take_check_report()
    }
    fn take_stop_end(&mut self) -> Option<StopEnd> {
        self.units.take_stop_end()
    }
    fn fixed_timer_state(
        &mut self,
        unit: pezate_exec_host::systemd_actions::FixedUnit,
    ) -> Result<String, pezate_exec_host::systemd::SystemdError> {
        self.fixed_systemd()?.fixed_timer_state(unit)
    }
    fn start_fixed(
        &mut self,
        unit: pezate_exec_host::systemd_actions::FixedUnit,
    ) -> Result<
        pezate_exec_host::systemd_actions::FixedStart,
        pezate_exec_host::systemd::SystemdError,
    > {
        self.fixed_systemd()?.start_fixed(
            unit,
            pezate_exec_host::systemd_actions::FIXED_START_DEADLINE,
        )
    }
}

impl DbusHost {
    /// The connection `check` uses, made on first use.
    fn fixed_systemd(
        &mut self,
    ) -> Result<&mut pezate_exec_host::systemd::Systemd, pezate_exec_host::systemd::SystemdError>
    {
        if self.fixed.is_none() {
            self.fixed = Some(pezate_exec_host::systemd::Systemd::connect()?);
        }
        self.fixed
            .as_mut()
            .ok_or(pezate_exec_host::systemd::SystemdError {
                code: "bus_unavailable",
            })
    }
}

impl DbusHost {
    /// Simulate on PackageKit, the installed versions taken from `pkgs`.
    fn simulate(
        &self,
        upgrades: &[(String, String)],
        pkgs: &Packages,
    ) -> Result<Prepared, HostError> {
        // By name only: a name installed for several architectures counts
        // as installed in each, which makes PackageKit's candidates
        // ambiguous and refused (the safe side).
        let installed = |name: &str, _arch: &str| pkgs.installed.get(name).cloned();
        self.not_offered.take();
        let mut slot = self
            .pk
            .try_borrow_mut()
            .map_err(|_| no("packagekit_busy"))?;
        if slot.is_none() {
            *slot = Some(PackageKit::connect().map_err(|e| no(e.code))?);
        }
        let pk = slot.as_mut().ok_or(no("packagekit_not_running"))?;
        let mut p = match pk.simulate_prepared(upgrades, &installed) {
            Ok(p) => p,
            Err(e) => {
                // Indexes into `upgrades` only: no text of PackageKit's.
                self.not_offered.set(pk.not_offered().to_vec());
                return Err(no(e.code));
            }
        };
        drop(slot);
        // Facts about locally rebuilt packages, measured here.
        p.resolution = self.real.annotate(p.resolution)?;
        Ok(p)
    }
}

impl Host for DbusHost {
    fn now(&self) -> String {
        self.real.now()
    }
    fn random_id(&mut self) -> Result<String, HostError> {
        self.real.random_id()
    }
    fn packages(&self) -> Result<Packages, HostError> {
        self.real.packages()
    }
    /// For showing: the package state is read here. Nothing is kept for
    /// an apply.
    fn resolve(&self, upgrades: &[(String, String)]) -> Result<Resolution, HostError> {
        let pkgs = self.real.packages()?;
        self.simulate(upgrades, &pkgs).map(|p| p.resolution)
    }
    fn targets_not_available(&self) -> Vec<usize> {
        self.not_offered.take()
    }
    /// V2: the installed versions come from the check's own
    /// read, and the simulation is kept for the apply.
    fn resolve_checked(
        &self,
        upgrades: &[(String, String)],
        pkgs: &Packages,
    ) -> Result<Resolution, HostError> {
        // A failed check leaves nothing to apply.
        *self
            .prepared
            .try_borrow_mut()
            .map_err(|_| no("packagekit_busy"))? = None;
        let p = self.simulate(upgrades, pkgs)?;
        let res = p.resolution.clone();
        *self
            .prepared
            .try_borrow_mut()
            .map_err(|_| no("packagekit_busy"))? = Some(p);
        Ok(res)
    }
    fn snapshot(&mut self) -> Result<String, HostError> {
        let plan = self.plan.clone().ok_or(no("no_running_plan"))?;
        if self.snapper.is_none() {
            self.snapper =
                Some(Snapper::connect(self.snapper_settings.clone()).map_err(|e| no(e.code))?);
        }
        let s = self.snapper.as_mut().ok_or(no("snapper_not_running"))?;
        s.create(&plan)
            .map(|n| n.to_string())
            .map_err(|e| no(e.code))
    }
    /// snapper's `GetConfig` for the configured config
    /// ([`SnapshotBackend::check_access`]): snapperd checks the caller there
    /// as for `CreateSingleSnapshot`. Reads only; creates nothing.
    fn snapshot_access(&mut self) -> Result<(), HostError> {
        if self.snapper.is_none() {
            self.snapper =
                Some(Snapper::connect(self.snapper_settings.clone()).map_err(|e| no(e.code))?);
        }
        let s = self.snapper.as_mut().ok_or(no("snapper_not_running"))?;
        s.check_access().map_err(|e| no(e.code))
    }
    /// Exactly what V2 simulated, once, never retried.
    fn apply(&mut self, res: &Resolution) -> Result<(), HostError> {
        let prepared = take_matching(self.prepared.get_mut(), res).map_err(|e| no(e.code))?;
        let report = PackageKit::apply_prepared(&prepared, APPLY_DEADLINE, &self.unit_dirs);
        let result = report.outcome.result.map_err(|e| no(e.code));
        self.apply_report = Some(report);
        result
    }
    fn package_manager_busy(&mut self) -> Result<bool, HostError> {
        self.real.package_manager_busy()
    }
    /// From dpkg's status file, read with the same checks as for the
    /// package state ([`pezate_pkgdb::Db::interrupted_count`]), and the
    /// records of its updates journal ([`dpkg_updates_pending`]). Reads
    /// only.
    fn dpkg_interrupted(&self) -> Result<u32, HostError> {
        let pending = dpkg_updates_pending(std::path::Path::new(DPKG_STATUS), 0)?;
        let bytes = self.real.dpkg_status_bytes()?;
        let db = pezate_pkgdb::parse_dpkg_status(&bytes).map_err(|e| no(e.code))?;
        let n = db.interrupted_count().saturating_add(pending);
        Ok(u32::try_from(n).unwrap_or(u32::MAX))
    }
    fn hold(&mut self, _name: &str, _hold: bool) -> Result<(), HostError> {
        Err(no("not_implemented"))
    }
    /// Restart, reload or stop; see [`unit_step`].
    fn unit(&mut self, action: UnitAction, name: &str) -> Result<(), HostError> {
        unit_step(&mut self.units, action, name)
    }
    fn file_info(&self, path: &str) -> Result<FileInfo, HostError> {
        self.real.file_info(path)
    }
    fn file_writable(&self, path: &str) -> Result<bool, HostError> {
        self.real.file_writable(path)
    }
    fn file_selinux_labelled(&self, path: &str) -> Result<bool, HostError> {
        self.real.file_selinux_labelled(path)
    }
    fn root_subvolume(&self) -> Result<pezate_exec::RootSubvolume, HostError> {
        self.real.root_subvolume()
    }
    fn btrfs_present(&self) -> bool {
        self.real.btrfs_present()
    }
    fn boot_config(&self) -> Result<(), pezate_exec::BootFinding> {
        self.real.boot_config()
    }
    fn package_boot_class(
        &self,
        name: &str,
        arch: Option<&str>,
    ) -> Result<Option<&'static str>, HostError> {
        self.real.package_boot_class(name, arch)
    }
    fn running_kernel(&self) -> Result<pezate_exec::RunningKernel, HostError> {
        self.real.running_kernel()
    }
    fn installed_kernel_images(&self) -> Result<Vec<(String, String)>, HostError> {
        self.real.installed_kernel_images()
    }
    fn boot_inventory(&self) -> Result<pezate_exec::BootInventory, HostError> {
        self.real.boot_inventory()
    }
    fn write_file(
        &mut self,
        path: &str,
        before: Option<&str>,
        content: &str,
    ) -> Result<(), HostError> {
        self.real.write_file(path, before, content)
    }
    fn check(&mut self, check: &CheckStep) -> Result<(), HostError> {
        self.real.check(check)
    }
    fn package_units(&self, name: &str, arch: Option<&str>) -> Result<Vec<String>, HostError> {
        self.real.package_units(name, arch)
    }
    fn unit_status(&mut self, name: &str) -> Result<pezate_exec::UnitStatus, HostError> {
        self.real.unit_status(name)
    }
    fn unit_restarts(&mut self, name: &str) -> Result<pezate_exec::RestartRead, HostError> {
        self.real.unit_restarts(name)
    }
    fn unit_invocation(&mut self, name: &str) -> Result<Option<String>, HostError> {
        self.real.unit_invocation(name)
    }
    fn ephemeral_port_range(&self) -> (u16, u16) {
        self.real.ephemeral_port_range()
    }
    fn sleep(&mut self, secs: u64) {
        self.real.sleep(secs)
    }
    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
        self.real.listening_ports()
    }
    fn failed_units(&mut self) -> Result<u32, HostError> {
        self.real.failed_units()
    }
    fn own_fetch_state(&mut self) -> Result<Option<pezate_exec::OwnFetchState>, HostError> {
        self.real.own_fetch_state()
    }
    fn failed_unit_names(
        &mut self,
        max: usize,
    ) -> Result<Option<pezate_exec::FailedUnitList>, HostError> {
        self.real.failed_unit_names(max)
    }
    fn active_service_timestamps(
        &mut self,
        max: usize,
    ) -> Result<Option<Vec<(String, u64)>>, HostError> {
        self.real.active_service_timestamps(max)
    }
    fn healthcheck_definitions(&mut self, profiles: &[String]) -> Definitions {
        self.real.healthcheck_definitions(profiles)
    }
    /// The helper's store root's, 0700, on disk, with room, and whether
    /// `/` is btrfs ([`pezate_exec_host::diff::probe`]). Reads only.
    fn diff_probe(&mut self) -> Result<pezate_exec::diff::Probe, &'static str> {
        pezate_exec_host::diff::probe(
            std::path::Path::new("/"),
            std::path::Path::new(pezate_exec_host::diff::STORE_DIR),
            0,
        )
    }
    /// From dpkg's status file and the resolution's measures
    /// ([`pezate_exec_host::diff::facts`]).
    fn diff_facts(
        &self,
        res: &Resolution,
    ) -> Result<Vec<pezate_exec::diff::PackageFacts>, HostError> {
        let bytes = self.real.dpkg_status_bytes()?;
        pezate_exec_host::diff::facts(&bytes, res).map_err(|_| no("pkgdb_unreadable"))
    }
    /// Ask PackageKit to put the new and previous `.deb` files in the
    /// system package cache (`DownloadPackages`, `store_in_cache` true):
    /// the new ids as V2 simulated them, the previous ones from `Resolve`
    /// with the `installed` filter. Best effort: whatever fails here, the
    /// root helper decides from what the cache holds (and refuses a
    /// package without a `.deb` it can check), so no answer stops the
    /// run. Changes no installed package.
    fn diff_fetch(&mut self, res: &Resolution) -> Result<(), HostError> {
        let prepared = self
            .prepared
            .try_borrow()
            .ok()
            .and_then(|p| p.as_ref().map(|p| p.package_ids.clone()))
            .unwrap_or_default();
        let Ok(mut slot) = self.pk.try_borrow_mut() else {
            return Ok(());
        };
        if slot.is_none() {
            *slot = PackageKit::connect().ok();
        }
        let Some(pk) = slot.as_mut() else {
            return Ok(());
        };
        let names: Vec<String> = res
            .changes
            .iter()
            .filter(|c| c.from.is_some())
            .map(|c| c.name.clone())
            .collect();
        let installed = pk.installed_ids(&names).unwrap_or_default();
        if let Ok(ids) = pezate_exec_host::packagekit::download_ids(res, &prepared, &installed) {
            let _ = pk.download_to_cache(&ids);
        }
        Ok(())
    }
    /// The input, the save unit and its result ([`crate::diff_io::save`]).
    fn diff_save(
        &mut self,
        input: &pezate_exec::diff::SaveInput,
    ) -> Result<pezate_exec::diff::SaveResult, HostError> {
        let at = self.real.now();
        crate::diff_io::save(&mut self.diff_starter, &self.diff_place, input, &at)
    }
    /// The restore unit and its result ([`crate::diff_io::restore`]).
    fn diff_restore(
        &mut self,
        plan_id: &str,
    ) -> Result<pezate_exec::diff::RestoreResult, HostError> {
        let at = self.real.now();
        crate::diff_io::restore(&mut self.diff_starter, &self.diff_place, plan_id, &at)
    }
    fn rollback(&mut self, snapshot: &str) -> Result<Rollback, HostError> {
        let plan = self.plan.clone().unwrap_or_default();
        let started_at = self.real.now();
        let report = crate::rollback::run(
            &mut self.starter,
            &self.results,
            &plan,
            snapshot,
            &started_at,
        );
        let answer = report.answer();
        self.last_target = report.new_default.filter(|_| report.rolled_back());
        self.last_target_id = report.new_default_id.filter(|_| self.last_target.is_some());
        self.last_left_behind = if report.code == crate::rollback::OUTCOME_UNKNOWN {
            (report.left_behind.clone(), report.left_behind_unread)
        } else {
            (None, None)
        };
        self.report = Some(report);
        answer
    }
    /// snapper's `GetSnapshot` for the recorded number, checked as right
    /// after it was taken ([`SnapshotBackend::verify`]: the number, a
    /// single snapshot, pezate's description and userdata for the plan,
    /// the executor's uid as creator). Reads only.
    fn check_snapshot(&mut self, plan_id: &str, snapshot: &str) -> Result<(), HostError> {
        let number = SnapshotNumber::parse(snapshot).map_err(|e| no(e.code))?;
        if self.snapper.is_none() {
            self.snapper =
                Some(Snapper::connect(self.snapper_settings.clone()).map_err(|e| no(e.code))?);
        }
        let s = self.snapper.as_mut().ok_or(no("snapper_not_running"))?;
        s.verify(plan_id, number).map_err(|e| no(e.code))
    }
    fn same_subvolume_as_root(&self, path: &str) -> Placement {
        self.real.same_subvolume_as_root(path)
    }
    fn placement_rule(&self, path: &str) -> Result<(), &'static str> {
        self.real.placement_rule(path)
    }
    fn boot_id(&self) -> Result<String, HostError> {
        self.real.boot_id()
    }
    /// snapper's `GetDefaultSnapshot` and `GetActiveSnapshot` for the
    /// configured config (reads only).
    fn snapshot_position(&mut self) -> Result<SnapshotPosition, HostError> {
        if self.snapper.is_none() {
            self.snapper =
                Some(Snapper::connect(self.snapper_settings.clone()).map_err(|e| no(e.code))?);
        }
        let s = self.snapper.as_mut().ok_or(no("snapper_not_running"))?;
        let default = s.get_default().map_err(|e| no(e.code))?;
        let booted = s.get_active().map_err(|e| no(e.code))?;
        Ok(SnapshotPosition {
            default: default.map(|n| n.to_string()),
            booted: booted.map(|n| n.to_string()),
        })
    }
    /// The `new_default` the helper wrote in its result file.
    fn rollback_target(&mut self) -> Option<String> {
        self.last_target.map(|n| n.to_string())
    }
    /// The `new_default_id` the helper wrote with it.
    fn rollback_target_id(&mut self) -> Option<u64> {
        self.last_target_id
    }
    /// The `left_behind` and `left_behind_unread` the helper wrote after
    /// a failed switch.
    fn rollback_left_behind(&mut self) -> (Option<Vec<u32>>, Option<&'static str>) {
        self.last_left_behind.clone()
    }
    fn persist(&mut self, _state: &[u8]) -> Result<(), HostError> {
        // The daemon's host writes the state, bound to the audit log.
        Err(no("not_implemented"))
    }
}

/// A fixed code: dpkg's updates journal directory could not be read
/// (a link, a wrong owner or mode, or an error), so whether dpkg left
/// updates unmerged is not known. V2 refuses with it.
pub const DPKG_UPDATES_UNREADABLE: &str = "dpkg_updates_unreadable";

/// How many records dpkg's updates journal holds: the `updates/`
/// directory next to the status file `status`, which must be owned by
/// `owner` and not writable by group or others, opened with no link in
/// any component ([`pezate_apt_index::fsread::open_dir`], as the diff
/// backup helper opens it). A missing directory holds none. Counted by
/// [`pezate_pkgdb::updates_pending`]. Reads only.
pub fn dpkg_updates_pending(status: &std::path::Path, owner: u32) -> Result<usize, HostError> {
    use pezate_apt_index::fsread::{self, Problem};
    let unreadable = || no(DPKG_UPDATES_UNREADABLE);
    let dir = status.parent().ok_or_else(unreadable)?.join("updates");
    let fd = match fsread::open_dir(&dir, owner, None) {
        Ok(fd) => fd,
        Err(Problem::Missing) => return Ok(0),
        Err(_) => return Err(unreadable()),
    };
    let mut names: Vec<Vec<u8>> = Vec::new();
    let mut d = rustix::fs::Dir::read_from(&fd).map_err(|_| unreadable())?;
    while let Some(e) = d.read() {
        let e = e.map_err(|_| unreadable())?;
        names.push(e.file_name().to_bytes().to_vec());
    }
    Ok(pezate_pkgdb::updates_pending(
        names.iter().map(Vec::as_slice),
    ))
}

#[cfg(test)]
#[path = "dbus_unit_tests.rs"]
mod dbus_unit_tests;

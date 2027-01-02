// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's [`Host`] on the real machine.
//!
//! What is done here so far: time, random ids, the state file, file steps,
//! the `unit_active`, `unit_inactive`, `port` (read from `/proc/net`,
//! never connecting)
//! and `config_test` checks (a health-check unit, see
//! [`crate::systemd_actions::Systemd::config_test`]), and reading the
//! installed packages, holds and inventory hash from the dpkg status
//! database, and the facts of the default health checks (a package's
//! services from its dpkg file list, a unit's state and the failed-unit
//! count from systemd, the listening ports from `/proc/net`, and the
//! health-check definitions from `/etc/pezate`). Resolving and applying upgrades, snapshots, setting holds and
//! unit actions answer `not_implemented` until their D-Bus calls
//! (PackageKit, snapper, systemd) are written; the executor then refuses or
//! stops, which is the safe side.
//!
//! The executor has no HTTP client: its unit has no network
//! (`IPAddressDeny=any`). An HTTP check is a health-check profile root
//! writes, run by `pezate-healthcheck-net@<profile>.service`.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use pezate_exec::{
    Definitions, FileInfo, Host, HostError, OwnFetchState, Packages, Placement, Resolution,
    Rollback, RootSubvolume, SnapshotPosition, UnitState, UnitStatus,
};
use pezate_pkgdb::Db;
use pezate_plan_model::{CheckKind, CheckStep, UnitAction};

use crate::custom::CustomCheck;
use crate::fs::Fs;
use crate::pkg_lock::{PACKAGE_LOCKS, PACKAGE_UNITS, PROC_LOCKS};
use crate::pkg_units::DPKG_INFO;
use crate::proc_net::{ephemeral_range, tcp_listening, tcp_listening_ports, PORT_RANGE, PROC_NET};
use crate::state::StateFile;
use crate::systemd::Systemd;
use crate::systemd_actions::HEALTHCHECK_DEADLINE;

pub use pezate_plan_model::time::utc;

/// Where dpkg keeps its status database on a production machine.
pub const DPKG_STATUS: &str = "/var/lib/dpkg/status";
/// The kernel's id of the running boot.
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

/// Check a boot id as the kernel prints it: a UUID in lowercase hex with
/// dashes, then a newline. Returns it without the newline.
pub fn parse_boot_id(text: &str) -> Result<String, HostError> {
    let id = text.strip_suffix('\n').unwrap_or(text);
    let ok = id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_digit() || (b'a'..=b'f').contains(&b),
        });
    if ok {
        Ok(id.to_string())
    } else {
        Err(no("bad_boot_id"))
    }
}

fn no(code: &'static str) -> HostError {
    HostError { code }
}

/// Where the health-check definitions are read from, afresh at every
/// baseline and health check, so that a change made with
/// `pezate-config-apply` while a procedure waits is seen.
#[derive(Debug, Clone)]
pub struct HealthcheckSource {
    /// The configuration directory (`/etc/pezate`).
    pub config_dir: String,
    /// The configuration file in it (`pezate.toml`).
    pub config_name: String,
    /// Its owner (root).
    pub config_owner: u32,
    /// Its group (root): `pezate.toml` is `root:root 0644` and never
    /// holds a secret.
    pub config_group: u32,
    /// The profile directory (`/etc/pezate/healthcheck.d`).
    pub profile_dir: PathBuf,
    /// The owner of the profiles and their directory (root).
    pub profile_owner: u32,
}

/// The hash of the `[healthcheck]` settings: the second check's delay,
/// each profile with its unit kind in the configured order, the settle
/// time and the ignored ports and units, as fixed lines (names are plain,
/// checked by the configuration).
pub fn settings_hash(h: &pezate_config::Healthcheck) -> String {
    let mut text = format!(
        "pezate-healthcheck-settings/1\nsecond_check_after={}\n",
        h.second_check_after
    );
    for p in &h.profiles {
        text.push_str(&format!("profile={} net={}\n", p.name, u8::from(p.net)));
    }
    text.push_str(&format!("settle={}\n", h.settle));
    for p in &h.ignore_ports {
        text.push_str(&format!("ignore_port={p}\n"));
    }
    for u in &h.ignore_units {
        text.push_str(&format!("ignore_unit={u}\n"));
    }
    pezate_plan_model::hash_bytes(text.as_bytes())
}

impl HealthcheckSource {
    /// The settings hash of the configuration on disk now. A missing file
    /// means the built-in defaults, as at the daemon's start.
    fn settings(&self) -> Result<String, HostError> {
        let cfg = match crate::config_file::load(
            &self.config_dir,
            &self.config_name,
            self.config_owner,
            self.config_group,
        ) {
            Ok(c) => c,
            Err(e) if e.code == "not_found" => pezate_config::parse(b"").map_err(|e| no(e.code))?,
            Err(e) => return Err(no(e.code)),
        };
        Ok(settings_hash(&cfg.healthcheck))
    }

    /// The hash of profile `name`'s file, read with the launcher's own
    /// rules ([`pezate_healthcheck::read_profile`]), so that the bytes
    /// hashed are the ones the launcher would run.
    fn profile(&self, name: &str) -> Result<String, HostError> {
        pezate_healthcheck::read_profile(&self.profile_dir, self.profile_owner, name)
            .map(|b| pezate_plan_model::hash_bytes(&b))
            .map_err(no)
    }
}

/// What the default checks see of a unit read from systemd (`None`: not
/// loaded, so not running).
pub fn unit_status_of(st: Option<&crate::systemd::UnitStatus>) -> UnitStatus {
    let Some(st) = st else {
        return UnitStatus {
            state: UnitState::Inactive,
            failed: false,
            oneshot: false,
            success: false,
            main_start: 0,
        };
    };
    let state = match st.active_state.as_str() {
        "active" => UnitState::Active,
        "activating" | "reloading" | "refreshing" => UnitState::Starting,
        "deactivating" => UnitState::Stopping,
        _ => UnitState::Inactive,
    };
    let svc = st.service.as_ref();
    UnitStatus {
        state,
        failed: st.active_state == "failed",
        oneshot: svc.is_some_and(|s| s.kind == "oneshot" && !s.remain_after_exit),
        success: svc.is_some_and(|s| s.result == "success"),
        main_start: svc.map_or(0, |s| s.main_start),
    }
}

/// `ExecMainCode` of a service whose main process exited (not killed by
/// a signal, nor dumped core): the `si_code` `CLD_EXITED` of waitid(2),
/// whose numeric value is 1 on Linux. Seen as `ExecMainCode=1` with
/// systemd 255 for a service that exited, both with 0 and with 193.
pub const EXEC_MAIN_CODE_EXITED: i32 = 1;

/// What the default check `failed_units_increased` sees of the
/// executor's own fetch unit read from systemd ([`crate::systemd::MainExit`];
/// `None`: not loaded, so not failed). The unit's file lists only 3 in
/// `SuccessExitStatus=`, so an exit with 193 leaves it `failed`
/// (systemd.service(5)). Only `ActiveState` `failed`,
/// `Result` `exit-code` (systemd.exec(5): "A service process exited with
/// a non-zero exit code"), `ExecMainCode` [`EXEC_MAIN_CODE_EXITED`] and
/// `ExecMainStatus` [`pezate_exec::OWN_FETCH_UNREACHABLE_STATUS`] is
/// [`OwnFetchState::FailedUnreachable`]; any other `failed` unit,
/// including a value not known here, is [`OwnFetchState::FailedOther`].
pub fn own_fetch_state_of(st: Option<&crate::systemd::MainExit>) -> OwnFetchState {
    let Some(st) = st else {
        return OwnFetchState::NotFailed;
    };
    if st.active_state != "failed" {
        return OwnFetchState::NotFailed;
    }
    if st.result == "exit-code"
        && st.code == EXEC_MAIN_CODE_EXITED
        && st.status == pezate_exec::OWN_FETCH_UNREACHABLE_STATUS
    {
        OwnFetchState::FailedUnreachable
    } else {
        OwnFetchState::FailedOther
    }
}

/// The real host.
#[derive(Debug)]
pub struct RealHost {
    fs: Fs,
    state: StateFile,
    systemd: Option<Systemd>,
    dpkg_status: PathBuf,
    dpkg_owner: u32,
    custom: Option<CustomCheck>,
    proc_net: PathBuf,
    healthcheck: Vec<pezate_config::HealthcheckProfile>,
    dpkg_info: PathBuf,
    healthcheck_source: Option<HealthcheckSource>,
    port_range: PathBuf,
    proc_locks: PathBuf,
    package_locks: Vec<PathBuf>,
    /// Where the `btrfs` program is looked for ([`crate::mountinfo::BTRFS`]).
    btrfs: Vec<PathBuf>,
    /// The root below which gate 1 and the kernel check read (`/`).
    boot_root: PathBuf,
    /// The owner of the boot configuration's files (root).
    boot_owner: u32,
    /// How long a `unit_inactive` check waits for a unit that is still
    /// `deactivating` (`[healthcheck] settle`).
    settle: u64,
    /// The marks of the last `unit_inactive` check that passed with any.
    check_report: Option<CheckReport>,
}

/// A `unit_inactive` check that passed with marks
/// ([`crate::systemd::INACTIVE_MARKS`]), or whose process list was not
/// read ([`crate::systemd::Inactive::processes_read`]), for the audit log
/// ([`RealHost::take_check_report`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    /// The unit checked (a plain unit name: the plan model checked it).
    pub unit: String,
    /// What passed, with its marks.
    pub inactive: crate::systemd::Inactive,
}

impl RealHost {
    /// A host writing files under `fs` and its state to `state`, reading
    /// the installed packages from the dpkg status file `dpkg_status`
    /// (normally [`DPKG_STATUS`]), which must be owned by `dpkg_owner`
    /// (root, 0, in production) and not writable by group or others.
    /// systemd is connected on first use.
    pub fn new(fs: Fs, state: StateFile, dpkg_status: PathBuf, dpkg_owner: u32) -> RealHost {
        RealHost {
            fs,
            state,
            systemd: None,
            dpkg_status,
            dpkg_owner,
            custom: None,
            proc_net: PathBuf::from(PROC_NET),
            healthcheck: Vec::new(),
            dpkg_info: PathBuf::from(DPKG_INFO),
            healthcheck_source: None,
            port_range: PathBuf::from(PORT_RANGE),
            proc_locks: PathBuf::from(PROC_LOCKS),
            package_locks: PACKAGE_LOCKS.iter().map(PathBuf::from).collect(),
            btrfs: crate::mountinfo::BTRFS.iter().map(PathBuf::from).collect(),
            boot_root: PathBuf::from("/"),
            boot_owner: 0,
            settle: pezate_exec::DefaultChecks::default().settle,
            check_report: None,
        }
    }

    /// How long a `unit_inactive` check waits for a unit still
    /// `deactivating`: the `[healthcheck] settle` time of the default
    /// checks (capped at [`pezate_exec::MAX_SETTLE_SECS`]).
    pub fn set_settle(&mut self, secs: u64) {
        self.settle = secs.min(pezate_exec::MAX_SETTLE_SECS);
    }

    /// The marks of the last `unit_inactive` check, when it passed with
    /// any; taken once. Cleared at the start of every check.
    pub fn take_check_report(&mut self) -> Option<CheckReport> {
        self.check_report.take()
    }

    /// Read the boot configuration and the running kernel below `root`
    /// instead of `/`, its files owned by `owner` instead of root (for
    /// tests).
    pub fn set_boot_root(&mut self, root: PathBuf, owner: u32) {
        self.boot_root = root;
        self.boot_owner = owner;
    }

    /// Look for the `btrfs` program at `paths` instead of
    /// [`crate::mountinfo::BTRFS`] (for tests).
    pub fn set_btrfs(&mut self, paths: Vec<PathBuf>) {
        self.btrfs = paths;
    }

    /// Read the kernel's lock table from `proc_locks` and look for locks on
    /// `locks` instead of [`PROC_LOCKS`] and [`PACKAGE_LOCKS`] (for tests).
    pub fn set_package_locks(&mut self, proc_locks: PathBuf, locks: Vec<PathBuf>) {
        self.proc_locks = proc_locks;
        self.package_locks = locks;
    }

    /// Read the ephemeral port range from `path` instead of
    /// [`PORT_RANGE`] (for tests).
    pub fn set_port_range(&mut self, path: PathBuf) {
        self.port_range = path;
    }

    /// The judge of whether a package holds data
    /// ([`crate::data_judge::HostDataJudge`]), reading the same dpkg
    /// status file and file lists as this host. The executor asks it
    /// only once the daemon installs it
    /// ([`pezate_exec::Executor::set_data_judge`]).
    pub fn data_judge(&self) -> crate::data_judge::HostDataJudge {
        crate::data_judge::HostDataJudge::new(
            self.dpkg_status.clone(),
            self.dpkg_info.clone(),
            self.dpkg_owner,
        )
    }

    /// Read the packages' file lists from `dir` instead of [`DPKG_INFO`]
    /// (for tests). They must be owned like the dpkg status file.
    pub fn set_dpkg_info(&mut self, dir: PathBuf) {
        self.dpkg_info = dir;
    }

    /// Where the health-check definitions are read. Without it, every
    /// baseline fails with `healthcheck_source_not_set`, so nothing runs.
    pub fn set_healthcheck_source(&mut self, source: HealthcheckSource) {
        self.healthcheck_source = Some(source);
    }

    /// The health-check profiles of the configuration
    /// (`[healthcheck] profiles`), which decide the unit a `config_test`
    /// check starts. Without them every `config_test` check is
    /// `healthcheck_profile_not_configured`.
    pub fn set_healthcheck_profiles(&mut self, profiles: Vec<pezate_config::HealthcheckProfile>) {
        self.healthcheck = profiles;
    }

    /// Read the socket tables of the `port` check from `dir` instead of
    /// [`PROC_NET`] (for tests).
    pub fn set_proc_net(&mut self, dir: PathBuf) {
        self.proc_net = dir;
    }

    /// Measure where upgraded packages came from on every resolution
    /// ([`RealHost::annotate`]). Production always sets this.
    pub fn set_custom_check(&mut self, check: CustomCheck) {
        self.custom = Some(check);
    }

    /// Fill in the facts about locally rebuilt packages
    /// ([`crate::custom`]) of a resolution the package manager made,
    /// reading the dpkg status afresh. Without a check set, the resolution
    /// is returned as it is (no facts: the host does not measure them).
    pub fn annotate(&self, res: Resolution) -> Result<Resolution, HostError> {
        match &self.custom {
            Some(c) => c.annotate(&self.pkgdb()?, res),
            None => Ok(res),
        }
    }

    /// The dpkg status database, read afresh on every call so that it is
    /// never older than the question asked.
    /// The bytes of dpkg's status file, read and checked as for
    /// [`Host::packages`] (for the diff backup's facts).
    pub fn dpkg_status_bytes(&self) -> Result<Vec<u8>, HostError> {
        read_status_file(&self.dpkg_status, self.dpkg_owner)
    }

    fn pkgdb(&self) -> Result<Db, HostError> {
        let bytes = read_status_file(&self.dpkg_status, self.dpkg_owner)?;
        pezate_pkgdb::parse_dpkg_status(&bytes).map_err(|e| no(e.code))
    }

    fn systemd(&mut self) -> Result<&mut Systemd, HostError> {
        if self.systemd.is_none() {
            self.systemd = Some(Systemd::connect().map_err(|e| no(e.code))?);
        }
        self.systemd.as_mut().ok_or(no("bus_unavailable"))
    }
}

/// Read a status file: a regular file, not through a symlink at the last
/// component, owned by `owner` and not writable by group or others (both
/// checked with `fstat` on the opened file), at most
/// [`pezate_pkgdb::MAX_INPUT`] bytes (one more byte is read so that a
/// larger file is refused by the parser, not cut short).
pub(crate) fn read_status_file(path: &Path, owner: u32) -> Result<Vec<u8>, HostError> {
    use rustix::fs::{FileType, Mode, OFlags};
    use rustix::io::Errno;
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::NOENT => no("pkgdb_missing"),
        Errno::LOOP => no("pkgdb_not_regular"),
        _ => no("pkgdb_unreadable"),
    })?;
    let st = rustix::fs::fstat(&fd).map_err(|_| no("pkgdb_unreadable"))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(no("pkgdb_not_regular"));
    }
    // Anyone else who can write the database can choose what the executor
    // believes is installed.
    if st.st_uid != owner || st.st_mode & 0o022 != 0 {
        return Err(no("pkgdb_writable_by_others"));
    }
    let max = pezate_pkgdb::MAX_INPUT as u64 + 1;
    let mut buf = Vec::new();
    std::fs::File::from(fd)
        .take(max)
        .read_to_end(&mut buf)
        .map_err(|_| no("pkgdb_unreadable"))?;
    Ok(buf)
}

impl Host for RealHost {
    fn now(&self) -> String {
        // A clock before 1970 is broken: answer the far future, so every
        // procedure counts as expired (the safe side), never the past.
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => utc(d.as_secs()),
            Err(_) => "9999-12-31T23:59:59Z".to_string(),
        }
    }

    fn random_id(&mut self) -> Result<String, HostError> {
        let mut b = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut b))
            .map_err(|_| no("random"))?;
        use std::fmt::Write;
        Ok(b.iter().fold(String::with_capacity(32), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        }))
    }

    fn packages(&self) -> Result<Packages, HostError> {
        let db = self.pkgdb()?;
        let by_name = db.by_name();
        // The part-way entries, by name: reported after an apply
        // (`after_state`), never read by a check. They come from the
        // status file with dpkg's updates journal laid on top, and from
        // nothing at all when the journal cannot be laid on top
        // ([`crate::dpkg_journal`]). Everything else here is the status
        // file alone.
        let overlay = crate::dpkg_journal::overlay(&db, &self.dpkg_status, self.dpkg_owner);
        if let Some(line) = crate::dpkg_journal::journal_line(&overlay) {
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "{line}");
        }
        let partway = overlay.map(|o| o.partway).unwrap_or_default();
        Ok(Packages {
            inventory_hash: db.inventory_hash(),
            installed: by_name.installed,
            ambiguous: by_name.ambiguous,
            held: db.held(),
            partway,
        })
    }

    fn resolve(&self, _upgrades: &[(String, String)]) -> Result<Resolution, HostError> {
        Err(no("not_implemented"))
    }

    fn snapshot(&mut self) -> Result<String, HostError> {
        Err(no("not_implemented"))
    }

    fn apply(&mut self, _res: &Resolution) -> Result<(), HostError> {
        Err(no("not_implemented"))
    }

    /// A lock on a dpkg or rpm lock file in `/proc/locks`, or an
    /// automatic upgrade service not inactive ([`crate::pkg_lock`]). Reads
    /// only, and needs no root.
    fn package_manager_busy(&mut self) -> Result<bool, HostError> {
        if crate::pkg_lock::locked(&self.proc_locks, &self.package_locks)? {
            return Ok(true);
        }
        for unit in PACKAGE_UNITS {
            if self.unit_status(unit)?.state != UnitState::Inactive {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn hold(&mut self, _name: &str, _hold: bool) -> Result<(), HostError> {
        Err(no("not_implemented"))
    }

    fn unit(&mut self, _action: UnitAction, _name: &str) -> Result<(), HostError> {
        Err(no("not_implemented"))
    }

    fn file_info(&self, path: &str) -> Result<FileInfo, HostError> {
        let i = self.fs.info(path).map_err(|e| no(e.code))?;
        Ok(FileInfo {
            exists: i.exists,
            // Anything but a regular file counts as one not to overwrite.
            executable: i.executable || (i.exists && !i.regular),
            in_snapshot: i.in_snapshot,
            other_xattr: i.other_xattr,
        })
    }

    /// [`Fs::writable`]: asked by the executor's own process, so with its
    /// user and inside its sandbox.
    fn file_writable(&self, path: &str) -> Result<bool, HostError> {
        self.fs.writable(path).map_err(|e| no(e.code))
    }

    /// [`Fs::selinux_labelled`]: the file's and its folder's attribute
    /// names, listed by the executor's own process.
    fn file_selinux_labelled(&self, path: &str) -> Result<bool, HostError> {
        self.fs.selinux_labelled(path).map_err(|e| no(e.code))
    }

    /// [`crate::mountinfo::read_root`] of the executor's own
    /// `/proc/self/mountinfo`; any problem is
    /// [`pezate_exec::ROOT_MOUNT_UNCLEAR`].
    fn root_subvolume(&self) -> Result<RootSubvolume, HostError> {
        crate::mountinfo::read_root(Path::new(crate::mountinfo::MOUNTINFO))
            .map_err(|_| no(pezate_exec::ROOT_MOUNT_UNCLEAR))
    }

    /// [`crate::mountinfo::program_present`] of [`crate::mountinfo::BTRFS`]
    /// (or the paths of [`RealHost::set_btrfs`]): looked at, never run.
    fn btrfs_present(&self) -> bool {
        crate::mountinfo::program_present(&self.btrfs)
    }

    /// Gate 1 of the boot-pin check ([`crate::bootgate::gate1`]), on files owned by root.
    fn boot_config(&self) -> Result<(), pezate_exec::BootFinding> {
        crate::bootgate::gate1(&self.boot_root, self.boot_owner).map_err(Into::into)
    }

    /// [`crate::pkg_units::package_boot_class`] of the dpkg lists.
    ///
    /// Without `arch` (V1: a plan step names no architecture), each
    /// architecture dpkg's status file has `name` installed for is
    /// looked at, so that a `Multi-Arch: same` package's
    /// `<name>:<arch>.list` is found;
    /// the first class found answers, any error refuses. A name not
    /// installed is looked up without an architecture (and so is
    /// `dpkg_list_missing` unless `<name>.list` exists).
    fn package_boot_class(
        &self,
        name: &str,
        arch: Option<&str>,
    ) -> Result<Option<&'static str>, HostError> {
        let class = |a: Option<&str>| {
            crate::pkg_units::package_boot_class(&self.dpkg_info, self.dpkg_owner, name, a)
        };
        if arch.is_some() {
            return class(arch);
        }
        let db = self.pkgdb()?;
        let archs: Vec<&str> = db
            .entries()
            .filter(|(n, _, _)| *n == name)
            .map(|(_, a, _)| a)
            .collect();
        if archs.is_empty() {
            return class(None);
        }
        for a in archs {
            if let Some(c) = class(Some(a))? {
                return Ok(Some(c));
            }
        }
        Ok(None)
    }

    /// [`crate::bootgate::running_kernel`].
    fn running_kernel(&self) -> Result<pezate_exec::RunningKernel, HostError> {
        crate::bootgate::running_kernel(&self.boot_root)
    }

    /// [`crate::bootinv::inventory`] below the boot root.
    fn boot_inventory(&self) -> Result<pezate_exec::BootInventory, HostError> {
        crate::bootinv::inventory(&self.boot_root, crate::bootinv::LIMITS)
    }

    /// The image packages of the dpkg status, read afresh. A name
    /// installed for several architectures at different versions is left
    /// out: its version would be a guess.
    fn installed_kernel_images(&self) -> Result<Vec<(String, String)>, HostError> {
        Ok(self
            .pkgdb()?
            .by_name()
            .installed
            .into_iter()
            .filter(|(n, _)| pezate_pkgver::kernel::image_release(n).is_some())
            .collect())
    }

    fn write_file(
        &mut self,
        path: &str,
        before: Option<&str>,
        content: &str,
    ) -> Result<(), HostError> {
        self.fs.write(path, before, content).map_err(|e| no(e.code))
    }

    fn check(&mut self, c: &CheckStep) -> Result<(), HostError> {
        self.check_report = None;
        match c.kind {
            CheckKind::UnitActive => {
                let name = c.name.as_deref().ok_or(no("bad_check"))?;
                let state = self.systemd()?.active_state(name).map_err(|e| no(e.code))?;
                if state == "active" {
                    Ok(())
                } else {
                    Err(no("unit_not_active"))
                }
            }
            CheckKind::UnitInactive => {
                let name = c.name.as_deref().ok_or(no("bad_check"))?;
                let settle = self.settle;
                let inactive = self
                    .systemd()?
                    .inactive_state(name, settle)
                    .map_err(|e| no(e.code))?;
                // Reported with marks, or when the process list was not
                // read: the audit then says so.
                if !inactive.marks.is_empty() || inactive.processes_read.is_some() {
                    self.check_report = Some(CheckReport {
                        unit: name.to_string(),
                        inactive,
                    });
                }
                Ok(())
            }
            CheckKind::Port => {
                let port = c.port.ok_or(no("bad_check"))?;
                if tcp_listening(&self.proc_net, port)? {
                    Ok(())
                } else {
                    Err(no("port_closed"))
                }
            }
            // Refused by the plan model; never run here.
            CheckKind::Http => Err(no("http_check_removed")),
            CheckKind::ConfigTest => {
                let name = c.profile.as_deref().ok_or(no("bad_check"))?;
                let net = self
                    .healthcheck
                    .iter()
                    .find(|p| p.name == name)
                    .map(|p| p.net)
                    .ok_or(no("healthcheck_profile_not_configured"))?;
                let outcome = self
                    .systemd()?
                    .config_test(name, net, HEALTHCHECK_DEADLINE)
                    .map_err(|e| no(e.code))?;
                outcome.verdict().map_err(no)
            }
        }
    }

    fn package_units(&self, name: &str, arch: Option<&str>) -> Result<Vec<String>, HostError> {
        crate::pkg_units::package_units(&self.dpkg_info, self.dpkg_owner, name, arch)
    }

    fn unit_status(&mut self, name: &str) -> Result<UnitStatus, HostError> {
        let st = self.systemd()?.unit_status(name).map_err(|e| no(e.code))?;
        Ok(unit_status_of(st.as_ref()))
    }

    fn unit_restarts(&mut self, name: &str) -> Result<pezate_exec::RestartRead, HostError> {
        let got = self
            .systemd()?
            .unit_restarts(name)
            .map_err(|e| no(e.code))?;
        Ok(match got {
            Some(f) => pezate_exec::RestartRead::Counted(pezate_exec::RestartCount {
                restarts: f.restarts,
                invocation: f.invocation,
            }),
            None => pezate_exec::RestartRead::NoCounter,
        })
    }

    fn unit_invocation(&mut self, name: &str) -> Result<Option<String>, HostError> {
        self.systemd()?
            .unit_invocation(name)
            .map_err(|e| no(e.code))
    }

    fn ephemeral_port_range(&self) -> (u16, u16) {
        ephemeral_range(&self.port_range)
    }

    fn sleep(&mut self, secs: u64) {
        std::thread::sleep(std::time::Duration::from_secs(secs));
    }

    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
        tcp_listening_ports(&self.proc_net)
    }

    fn failed_units(&mut self) -> Result<u32, HostError> {
        self.systemd()?.n_failed_units().map_err(|e| no(e.code))
    }

    fn failed_unit_names(
        &mut self,
        max: usize,
    ) -> Result<Option<pezate_exec::FailedUnitList>, HostError> {
        let (names, truncated) = self
            .systemd()?
            .failed_unit_names(max)
            .map_err(|e| no(e.code))?;
        Ok(Some(pezate_exec::FailedUnitList { names, truncated }))
    }

    fn active_service_timestamps(
        &mut self,
        max: usize,
    ) -> Result<Option<Vec<(String, u64)>>, HostError> {
        self.systemd()?
            .active_service_timestamps(max)
            .map_err(|e| no(e.code))
    }

    fn own_fetch_state(&mut self) -> Result<Option<OwnFetchState>, HostError> {
        let st = self
            .systemd()?
            .main_exit(pezate_exec::OWN_FETCH_UNIT)
            .map_err(|e| no(e.code))?;
        Ok(Some(own_fetch_state_of(st.as_ref())))
    }

    fn healthcheck_definitions(&mut self, profiles: &[String]) -> Definitions {
        let unset = || Err(no("healthcheck_source_not_set"));
        match &self.healthcheck_source {
            Some(src) => Definitions {
                settings: src.settings(),
                profiles: profiles
                    .iter()
                    .map(|p| (p.clone(), src.profile(p)))
                    .collect(),
            },
            None => Definitions {
                settings: unset(),
                profiles: profiles.iter().map(|p| (p.clone(), unset())).collect(),
            },
        }
    }

    fn rollback(&mut self, _snapshot: &str) -> Result<Rollback, HostError> {
        Err(no("not_implemented"))
    }

    fn check_snapshot(&mut self, _plan_id: &str, _snapshot: &str) -> Result<(), HostError> {
        // The snapper client lives in the daemon's host.
        Err(no("not_implemented"))
    }

    fn same_subvolume_as_root(&self, path: &str) -> Placement {
        self.fs.same_subvolume_as_root(path)
    }

    fn placement_rule(&self, path: &str) -> Result<(), &'static str> {
        crate::placement::measure_dir(&self.boot_root, path, self.boot_owner)
    }

    fn boot_id(&self) -> Result<String, HostError> {
        let mut text = String::new();
        std::fs::File::open(BOOT_ID)
            .and_then(|f| f.take(64).read_to_string(&mut text))
            .map_err(|_| no("boot_id_unreadable"))?;
        parse_boot_id(&text)
    }

    fn snapshot_position(&mut self) -> Result<SnapshotPosition, HostError> {
        // The snapper client lives in the daemon's host.
        Err(no("not_implemented"))
    }

    fn rollback_target(&mut self) -> Option<String> {
        None
    }

    fn persist(&mut self, state: &[u8]) -> Result<(), HostError> {
        self.state.save(state).map_err(|_| no("persist_failed"))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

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
        let d = std::env::temp_dir().join(format!("pezate-host-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("root")).unwrap();
        std::fs::create_dir_all(d.join("state")).unwrap();
        std::fs::set_permissions(d.join("state"), std::fs::Permissions::from_mode(0o700)).unwrap();
        TmpDir(d)
    }

    fn me() -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().uid()
    }

    fn my_gid() -> u32 {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata("/proc/self").unwrap().gid()
    }

    fn host_owned(d: &Path, status: PathBuf, owner: u32) -> RealHost {
        let fs = Fs::open(d.join("root").to_str().unwrap(), vec![], me()).unwrap();
        let state = StateFile::new(d.join("state"), "state.json", me()).unwrap();
        let mut h = RealHost::new(fs, state, status, owner);
        h.set_btrfs(vec![fake_btrfs(d)]);
        h
    }

    /// A stand-in `btrfs` under `d` that is never run: the build machine
    /// may have none, and V1 refuses without it.
    fn fake_btrfs(d: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let bin = d.join("btrfs-bin");
        if !bin.exists() {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(&bin, "#!/bin/sh\nexit 1\n").unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        bin
    }

    fn host(d: &Path, status: PathBuf) -> RealHost {
        host_owned(d, status, me())
    }

    /// Write a status file with mode 0644 whatever the umask is.
    fn write_status(p: &Path, content: &[u8]) {
        std::fs::write(p, content).unwrap();
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o644)).unwrap();
    }

    const STATUS: &str = "Package: openssl\nStatus: hold ok installed\nArchitecture: amd64\n\
        Version: 3.0.15-1~deb12u1\nDescription: x\n more\n\n\
        Package: zlib1g\nStatus: install ok installed\nArchitecture: amd64\n\
        Version: 1:1.2.13.dfsg-1\n\n\
        Package: libfoo1\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0\n\n\
        Package: libfoo1\nStatus: install ok installed\nArchitecture: i386\nVersion: 1.1\n";

    /// Every part-way entry is named with its state, the least finished
    /// one for a name with several; none of them is installed, and the
    /// hash, the holds and the installed names are those of the same file
    /// without them.
    #[test]
    fn part_way_entries_are_named_with_their_state() {
        use pezate_exec::PartwayState as P;
        let d = tmp("pkgdb-partway");
        let p = d.join("status");
        let extra = "\nPackage: nginx\nStatus: install ok half-configured\n\
            Architecture: amd64\nVersion: 1.24.0-2\n\n\
            Package: libbar2\nStatus: install ok triggers-pending\n\
            Architecture: amd64\nVersion: 2.0\n\n\
            Package: libbar2\nStatus: install ok unpacked\n\
            Architecture: i386\nVersion: 2.0\n\n\
            Package: curl\nStatus: install reinstreq half-installed\n\
            Architecture: amd64\n";
        write_status(&p, format!("{STATUS}{extra}").as_bytes());
        let pk = host(&d, p.clone()).packages().unwrap();
        let want: std::collections::BTreeMap<String, P> = [
            ("curl", P::HalfInstalled),
            ("libbar2", P::Unpacked),
            ("nginx", P::HalfConfigured),
        ]
        .into_iter()
        .map(|(n, s)| (n.to_string(), s))
        .collect();
        assert_eq!(pk.partway, want);
        for name in want.keys() {
            assert_eq!(pk.version(name).unwrap(), None, "{name}");
        }
        write_status(&p, STATUS.as_bytes());
        let plain = host(&d, p).packages().unwrap();
        assert_eq!(
            (&pk.inventory_hash, &pk.installed, &pk.ambiguous, &pk.held),
            (
                &plain.inventory_hash,
                &plain.installed,
                &plain.ambiguous,
                &plain.held
            )
        );
        // The words of the two lists are the same five.
        let here: Vec<&str> = P::ALL.iter().map(|s| s.as_str()).collect();
        let there: Vec<&str> = pezate_pkgdb::PartwayState::ALL
            .iter()
            .map(|s| s.as_str())
            .collect();
        assert_eq!(here, there);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn packages_from_the_status_file() {
        let d = tmp("pkgdb");
        let p = d.join("status");
        write_status(&p, STATUS.as_bytes());
        let h = host(&d, p.clone());
        let db = pezate_pkgdb::parse_dpkg_status(STATUS.as_bytes()).unwrap();
        let pk = h.packages().unwrap();
        assert_eq!(pk.inventory_hash, db.inventory_hash());
        assert_eq!(pk.version("zlib1g").unwrap(), Some("1:1.2.13.dfsg-1"));
        assert_eq!(pk.version("openssl").unwrap(), Some("3.0.15-1~deb12u1"));
        assert_eq!(pk.version("nosuch").unwrap(), None);
        assert_eq!(pk.version("libfoo1").unwrap_err().code, "ambiguous_arch");
        assert!(!pk.installed.contains_key("libfoo1"));
        assert_eq!(pk.ambiguous, vec!["libfoo1".to_string()]);
        assert_eq!(pk.held, vec!["openssl".to_string()]);
        assert!(pk.partway.is_empty());
        // Read afresh each time: a change on disk is seen.
        write_status(&p, b"Package: zlib1g\nStatus: install ok installed\n");
        assert_eq!(h.packages().unwrap_err().code, "missing_arch");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_file_must_be_a_regular_file() {
        let d = tmp("pkgdb-bad");
        let real = d.join("real");
        write_status(&real, STATUS.as_bytes());
        let link = d.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(
            host(&d, link).packages().unwrap_err().code,
            "pkgdb_not_regular"
        );
        assert_eq!(
            host(&d, d.join("root")).packages().unwrap_err().code,
            "pkgdb_not_regular"
        );
        assert_eq!(
            host(&d, d.join("missing")).packages().unwrap_err().code,
            "pkgdb_missing"
        );
        // A symlink in a parent directory is not the last component and is
        // followed, like any path.
        let sub = d.join("sub");
        std::os::unix::fs::symlink(&d, &sub).unwrap();
        assert!(host(&d, sub.join("real")).packages().is_ok());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_file_owner_and_mode() {
        let d = tmp("pkgdb-owner");
        let p = d.join("status");
        write_status(&p, STATUS.as_bytes());
        assert!(host(&d, p.clone()).packages().is_ok());
        // Another owner (root, when the tests do not run as root).
        let other = me().wrapping_add(1);
        assert_eq!(
            host_owned(&d, p.clone(), other)
                .packages()
                .unwrap_err()
                .code,
            "pkgdb_writable_by_others"
        );
        // Group- or other-writable.
        for mode in [0o664, 0o646, 0o666, 0o620, 0o602] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(
                host(&d, p.clone()).packages().unwrap_err().code,
                "pkgdb_writable_by_others",
                "{mode:o}"
            );
        }
        // Read-only for everyone, or private to the owner, is fine.
        for mode in [0o444, 0o600, 0o640, 0o755] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(host(&d, p.clone()).packages().is_ok(), "{mode:o}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_file_with_latin1_description() {
        let d = tmp("pkgdb-latin1");
        let p = d.join("status");
        let mut s = STATUS.as_bytes().to_vec();
        s.extend_from_slice(b"\n\nPackage: old\nStatus: install ok installed\n");
        s.extend_from_slice(b"Architecture: all\nVersion: 1\nDescription: caf\xe9\n");
        write_status(&p, &s);
        let pk = host(&d, p).packages().unwrap();
        assert_eq!(pk.version("old").unwrap(), Some("1"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn status_file_too_large_is_refused() {
        let d = tmp("pkgdb-big");
        let p = d.join("status");
        let f = std::fs::File::create(&p).unwrap();
        f.set_len(pezate_pkgdb::MAX_INPUT as u64 + 10).unwrap();
        drop(f);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(host(&d, p).packages().unwrap_err().code, "too_large");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn real_status_file_if_present() {
        if std::fs::symlink_metadata(DPKG_STATUS).is_err() {
            return;
        }
        let d = tmp("pkgdb-real");
        let h = host_owned(&d, PathBuf::from(DPKG_STATUS), 0);
        let pk = h.packages().unwrap();
        assert_eq!(pk.inventory_hash.len(), 71);
        assert!(pk.inventory_hash.starts_with("sha256:"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn boot_ids() {
        let id = "0f4c3f1e-6a2b-4c1d-9e8f-0123456789ab";
        assert_eq!(parse_boot_id(&format!("{id}\n")).unwrap(), id);
        assert_eq!(parse_boot_id(id).unwrap(), id);
        for bad in [
            "",
            "0F4C3F1E-6A2B-4C1D-9E8F-0123456789AB",
            "0f4c3f1e6a2b4c1d9e8f0123456789ab",
            "0f4c3f1e-6a2b-4c1d-9e8f-0123456789ab\n\n",
            "0f4c3f1e-6a2b-4c1d-9e8f-0123456789ag",
        ] {
            assert!(parse_boot_id(bad).is_err(), "{bad}");
        }
        // This machine's, if there is one.
        if let Ok(t) = std::fs::read_to_string(BOOT_ID) {
            assert!(parse_boot_id(&t).is_ok(), "{t}");
        }
    }

    fn port_check(port: u16) -> CheckStep {
        CheckStep {
            kind: CheckKind::Port,
            name: None,
            port: Some(port),
            url: None,
            expect: None,
            profile: None,
        }
    }

    #[test]
    fn port_check_reads_the_socket_tables() {
        let d = tmp("procnet");
        let net = d.join("net");
        std::fs::create_dir_all(&net).unwrap();
        let head = "  sl  local_address rem_address   st tx_queue rx_queue\n";
        let row = |ip: [u8; 4], port: u16, st: &str| {
            format!(
                "   0: {:08X}:{port:04X} 00000000:0000 {st} 00000000:00000000\n",
                u32::from_ne_bytes(ip)
            )
        };
        let table = format!(
            "{head}{}{}",
            row([127, 0, 0, 1], 8080, "0A"),
            row([127, 0, 0, 1], 9090, "01")
        );
        std::fs::write(net.join("tcp"), table).unwrap();
        let mut h = host(&d, d.join("status"));
        h.set_proc_net(net.clone());
        assert!(h.check(&port_check(8080)).is_ok());
        assert_eq!(h.check(&port_check(9090)).unwrap_err().code, "port_closed");
        assert_eq!(h.check(&port_check(1)).unwrap_err().code, "port_closed");
        // Unreadable: the check could not run, not a closed port.
        std::fs::remove_file(net.join("tcp")).unwrap();
        let e = h.check(&port_check(8080)).unwrap_err().code;
        assert_eq!(e, "proc_net_unreadable");
        assert!(!pezate_exec::CHECK_VERDICTS.contains(&e));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn config_test_needs_a_configured_profile() {
        let d = tmp("hcprofile");
        let mut h = host(&d, d.join("status"));
        let c = |p: &str| CheckStep {
            kind: CheckKind::ConfigTest,
            port: None,
            profile: Some(p.to_string()),
            ..port_check(1)
        };
        // Refused before systemd is reached: not a verdict.
        let e = h.check(&c("nginx")).unwrap_err().code;
        assert_eq!(e, "healthcheck_profile_not_configured");
        assert!(!pezate_exec::CHECK_VERDICTS.contains(&e));
        h.set_healthcheck_profiles(vec![pezate_config::HealthcheckProfile {
            name: "web".into(),
            net: true,
        }]);
        assert_eq!(
            h.check(&c("nginx")).unwrap_err().code,
            "healthcheck_profile_not_configured"
        );
        let http = CheckStep {
            kind: CheckKind::Http,
            port: None,
            url: Some("http://127.0.0.1/".into()),
            expect: Some(200),
            ..port_check(1)
        };
        let e = h.check(&http).unwrap_err().code;
        assert_eq!(e, "http_check_removed");
        assert!(!pezate_exec::CHECK_VERDICTS.contains(&e));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn default_check_facts() {
        let d = tmp("facts");
        let mut h = host(&d, d.join("status"));
        // The listening ports, from the socket tables.
        let net = d.join("net");
        std::fs::create_dir_all(&net).unwrap();
        let row = |port: u16, st: &str| {
            format!("   0: 0100007F:{port:04X} 00000000:0000 {st} 00000000:00000000\n")
        };
        let head = "  sl  local_address rem_address   st tx_queue rx_queue\n";
        std::fs::write(
            net.join("tcp"),
            format!("{head}{}{}{}", row(80, "0A"), row(22, "0A"), row(9, "01")),
        )
        .unwrap();
        h.set_proc_net(net);
        assert_eq!(h.listening_ports().unwrap(), vec![22, 80]);
        // A package's services, from its dpkg file list.
        let info = d.join("info");
        std::fs::create_dir_all(&info).unwrap();
        std::fs::set_permissions(&info, std::fs::Permissions::from_mode(0o755)).unwrap();
        write_status(
            &info.join("openssh-server.list"),
            b"/lib/systemd/system/ssh.service\n/lib/systemd/system/ssh@.service\n",
        );
        h.set_dpkg_info(info.clone());
        assert_eq!(
            h.package_units("openssh-server", Some("amd64")).unwrap(),
            vec!["ssh.service"]
        );
        // Gate 1 at V1 (no architecture given) finds a Multi-Arch: same
        // package's `<name>:<arch>.list` from the status file.
        let status = d.join("status-ma");
        write_status(
            &status,
            b"Package: libssl3t64\nStatus: install ok installed\nArchitecture: amd64\n\
              Version: 3.0.13-0ubuntu3.4\n\n\
              Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.39-0ubuntu8\n\n\
              Package: libc6\nStatus: install ok installed\nArchitecture: i386\nVersion: 2.39-0ubuntu8\n",
        );
        h.dpkg_status = status;
        write_status(
            &info.join("libssl3t64:amd64.list"),
            b"/.\n/usr/lib/x86_64-linux-gnu/libssl.so.3\n",
        );
        assert_eq!(h.package_boot_class("libssl3t64", None).unwrap(), None);
        // Every installed architecture: the i386 list has a boot path.
        write_status(
            &info.join("libc6:amd64.list"),
            b"/.\n/usr/lib/x86_64-linux-gnu/libc.so.6\n",
        );
        write_status(&info.join("libc6:i386.list"), b"/.\n/boot/x\n");
        assert_eq!(
            h.package_boot_class("libc6", None).unwrap(),
            Some(pezate_exec::boot::BOOT_PATH)
        );
        // Not installed: no list, files unknown.
        assert_eq!(
            h.package_boot_class("libnew1", None).unwrap_err().code,
            "dpkg_list_missing"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn installed_kernel_images_from_the_status() {
        let d = tmp("kimages");
        let status = d.join("status-k");
        write_status(
            &status,
            b"Package: linux-image-6.8.0-49-generic\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.8.0-49.49\n\n\
              Package: linux-image-unsigned-6.8.0-50-generic\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.8.0-50.51\n\n\
              Package: linux-image-generic\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.8.0.50.51\n\n\
              Package: linux-headers-6.8.0-50-generic\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.8.0-50.51\n\n\
              Package: openssl\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.0.13-0ubuntu3.4\n",
        );
        let h = host(&d, status);
        assert_eq!(
            h.installed_kernel_images().unwrap(),
            vec![
                (
                    "linux-image-6.8.0-49-generic".to_string(),
                    "6.8.0-49.49".to_string()
                ),
                (
                    "linux-image-unsigned-6.8.0-50-generic".to_string(),
                    "6.8.0-50.51".to_string()
                ),
            ]
        );
        // No status file: an error, never an empty list.
        let h = host(&d, d.join("missing"));
        assert!(h.installed_kernel_images().is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn healthcheck_definitions_are_read_afresh() {
        let d = tmp("hcdefs");
        let mut h = host(&d, d.join("status"));
        let names = vec!["web".to_string()];
        // No source: nothing can be measured, so nothing runs.
        let defs = h.healthcheck_definitions(&names);
        assert_eq!(
            defs.settings.unwrap_err().code,
            "healthcheck_source_not_set"
        );
        let etc = d.join("etc");
        let hcd = etc.join("healthcheck.d");
        std::fs::create_dir_all(&hcd).unwrap();
        for p in [&etc, &hcd] {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        h.set_healthcheck_source(HealthcheckSource {
            config_dir: etc.to_str().unwrap().to_string(),
            config_name: "pezate.toml".into(),
            config_owner: me(),
            config_group: my_gid(),
            profile_dir: hcd.clone(),
            profile_owner: me(),
        });
        // No configuration file: the defaults.
        let defaults = settings_hash(&pezate_config::parse(b"").unwrap().healthcheck);
        let defs = h.healthcheck_definitions(&names);
        assert_eq!(defs.settings.clone().unwrap(), defaults);
        assert_eq!(defs.profiles[0].0, "web");
        assert_eq!(
            defs.profiles[0].1.clone().unwrap_err().code,
            "profile_missing"
        );
        // A profile and a configuration naming it.
        let profile = hcd.join("web.toml");
        write_status(&profile, b"command = [\"/bin/true\"]\n");
        let conf = etc.join("pezate.toml");
        write_status(&conf, b"[healthcheck]\nprofiles = [\"web\"]\n");
        let a = h.healthcheck_definitions(&names);
        let pa = a.profiles[0].1.clone().unwrap();
        assert_eq!(
            pa,
            pezate_plan_model::hash_bytes(b"command = [\"/bin/true\"]\n")
        );
        assert_ne!(a.settings.clone().unwrap(), defaults);
        // Edited on disk: both are seen without a restart.
        write_status(&profile, b"command = [\"/bin/false\"]\n");
        write_status(
            &conf,
            b"[healthcheck]\nprofiles = [\"web\"]\nnet_profiles = [\"web\"]\n",
        );
        let b = h.healthcheck_definitions(&names);
        assert_ne!(b.profiles[0].1.clone().unwrap(), pa);
        assert_ne!(b.settings.clone().unwrap(), a.settings.clone().unwrap());
        // Unchanged: the same hashes.
        assert_eq!(h.healthcheck_definitions(&names), b);
        // A profile others can write is not read.
        std::fs::set_permissions(&profile, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(
            h.healthcheck_definitions(&names).profiles[0]
                .1
                .clone()
                .unwrap_err()
                .code,
            "profile_writable_by_others"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn settings_hash_covers_the_delay_and_each_profile() {
        let cfg = |s: &str| pezate_config::parse(s.as_bytes()).unwrap().healthcheck;
        let base = settings_hash(&cfg("[healthcheck]\nprofiles = [\"a\", \"b\"]\n"));
        for other in [
            "[healthcheck]\nprofiles = [\"a\"]\n",
            "[healthcheck]\nprofiles = [\"b\", \"a\"]\n",
            "[healthcheck]\nprofiles = [\"a\", \"b\"]\nnet_profiles = [\"b\"]\n",
            "[healthcheck]\nprofiles = [\"a\", \"b\"]\nsecond_check_after = 600\n",
            "[healthcheck]\nprofiles = [\"a\", \"b\"]\nsettle = 30\n",
            "[healthcheck]\nprofiles = [\"a\", \"b\"]\nignore_ports = [22]\n",
            "[healthcheck]\nprofiles = [\"a\", \"b\"]\nignore_units = [\"a.service\"]\n",
        ] {
            assert_ne!(settings_hash(&cfg(other)), base, "{other}");
        }
        assert_eq!(
            settings_hash(&cfg(
                "[healthcheck]\nprofiles = [\"a\", \"b\"]\nsecond_check_after = 300\n"
            )),
            base
        );
    }

    #[test]
    fn unit_states_for_the_default_checks() {
        use crate::systemd::{ServiceStatus, UnitStatus as Raw};
        let svc = |state: &str, kind: &str, remain: bool, result: &str| Raw {
            active_state: state.into(),
            service: Some(ServiceStatus {
                kind: kind.into(),
                remain_after_exit: remain,
                result: result.into(),
                main_start: 42,
            }),
        };
        assert_eq!(unit_status_of(None).state, UnitState::Inactive);
        assert_eq!(unit_status_of(None).main_start, 0);
        for (st, want) in [
            ("active", UnitState::Active),
            ("activating", UnitState::Starting),
            ("deactivating", UnitState::Stopping),
            ("reloading", UnitState::Starting),
            ("refreshing", UnitState::Starting),
            ("inactive", UnitState::Inactive),
            ("failed", UnitState::Inactive),
            ("maintenance", UnitState::Inactive),
        ] {
            assert_eq!(
                unit_status_of(Some(&svc(st, "simple", false, "success"))).state,
                want
            );
        }
        let one = unit_status_of(Some(&svc("inactive", "oneshot", false, "success")));
        assert!(one.oneshot && one.success);
        assert_eq!(one.main_start, 42);
        assert!(!unit_status_of(Some(&svc("active", "oneshot", true, "success"))).oneshot);
        assert!(!unit_status_of(Some(&svc("failed", "oneshot", false, "exit-code"))).success);
        let timer = Raw {
            active_state: "active".into(),
            service: None,
        };
        let t = unit_status_of(Some(&timer));
        assert!(t.state == UnitState::Active && !t.oneshot);
    }

    /// Only `failed`, `exit-code`, exited and 193 is "unreachable".
    /// ExecMainCode 1 = exited, 2 = killed, 3 = dumped (the si_code
    /// values of waitid(2) on Linux); any other value is not known here.
    #[test]
    fn the_fetch_unit_is_unreachable_only_for_its_own_exit_status() {
        use crate::systemd::MainExit;
        let ex = |state: &str, result: &str, code: i32, status: i32| MainExit {
            active_state: state.into(),
            result: result.into(),
            code,
            status,
        };
        assert_eq!(own_fetch_state_of(None), OwnFetchState::NotFailed);
        assert_eq!(
            own_fetch_state_of(Some(&ex("failed", "exit-code", 1, 193))),
            OwnFetchState::FailedUnreachable
        );
        for st in ["active", "activating", "inactive", "deactivating"] {
            // Not failed: whatever the last run's values say.
            assert_eq!(
                own_fetch_state_of(Some(&ex(st, "exit-code", 1, 193))),
                OwnFetchState::NotFailed,
                "{st}"
            );
        }
        for (result, code, status) in [
            // Other exit statuses of the fetcher (1: on this host; 2: a
            // source failed other than by being unreachable, TLS
            // included), a panic, and a status near 193.
            ("exit-code", 1, 1),
            ("exit-code", 1, 2),
            ("exit-code", 1, 101),
            ("exit-code", 1, 192),
            ("exit-code", 1, 194),
            // Command not found, and systemd's own codes.
            ("exit-code", 1, 127),
            ("exit-code", 1, 203),
            // Killed or dumped (the status is then a signal).
            ("signal", 2, 9),
            ("core-dump", 3, 6),
            ("exit-code", 2, 193),
            ("exit-code", 3, 193),
            // A code not known here, and none.
            ("exit-code", 0, 193),
            ("exit-code", 4, 193),
            // Other results with the same status.
            ("timeout", 1, 193),
            ("oom-kill", 1, 193),
            ("watchdog", 1, 193),
            ("start-limit-hit", 1, 193),
            ("resources", 1, 193),
            ("", 1, 193),
        ] {
            assert_eq!(
                own_fetch_state_of(Some(&ex("failed", result, code, status))),
                OwnFetchState::FailedOther,
                "{result} {code} {status}"
            );
        }
    }

    /// V1 with this host over a temporary root: a file step is accepted
    /// where this process can write, and refused with
    /// `file_step_needs_helper` where it cannot, with nothing stored.
    #[test]
    fn v1_asks_this_process_whether_it_can_write_the_target() {
        use pezate_exec::{
            Config, DefaultChecks, Executor, RollbackMode, SecondSigner, FILE_STEP_NEEDS_HELPER,
        };
        use pezate_plan_model::{FileStep, Procedure, Step};
        let d = tmp("writable");
        let app = d.join("root/etc/app");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).unwrap();
        let boot = crate::bootgate::tests::form_a("host-writable");
        let host = || {
            let fs = Fs::open(d.join("root").to_str().unwrap(), vec!["/".into()], me()).unwrap();
            let state = StateFile::new(d.join("state"), "state.json", me()).unwrap();
            let mut h = RealHost::new(fs, state, d.join("status"), me());
            h.set_btrfs(vec![fake_btrfs(&d)]);
            // Gate 1 on a boot tree of the accepted shape.
            h.set_boot_root(boot.root.clone(), me());
            h
        };
        let cfg = || Config {
            host_id: "0123456789abcdef0123456789abcdef".into(),
            format: pezate_pkgver::Format::Deb,
            signers: vec![],
            second_signer: SecondSigner::Same,
            max_pending: 8,
            file_allow: vec!["/etc/app".into()],
            unit_allow: vec![],
            package_allow: vec![],
            packages_all_security: false,
            healthcheck_allow: vec![],
            rollback_mode: RollbackMode::Auto,
            second_check_after: 300,
            defaults: DefaultChecks::default(),
            restore_backend: pezate_exec::RestoreBackend::Snapper,
            protection_level: pezate_exec::Declaration::Declared(pezate_exec::ProtectionLevel::Pl1),
            custom_packages: pezate_exec::CustomPackages::Mark,
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let plan = |id: &str| {
            pezate_plan_model::canonical(&Procedure {
                schema: pezate_plan_model::SCHEMA.into(),
                plan_id: id.into(),
                host_id: "0123456789abcdef0123456789abcdef".into(),
                created_at: utc(now - 60),
                expires_at: utc(now + 3600),
                inventory_hash: format!("sha256:{}", "a".repeat(64)),
                steps: vec![
                    Step::Snapshot {},
                    Step::File(FileStep {
                        path: "/etc/app/new.conf".into(),
                        before_sha256: None,
                        content: "x".into(),
                    }),
                ],
                explain: None,
                notices_incomplete: false,
                osv_upstream_old_hours: None,
                affected_not_planned: None,
                fixed_unverified: Vec::new(),
                to_replaced: Vec::new(),
            })
            .unwrap()
        };
        let mut x = Executor::new(cfg(), host()).unwrap();
        x.submit(&plan("pp-1")).unwrap();
        assert!(x.state("pp-1").is_some());
        assert!(d.join("state/state.json").exists());
        if me() == 0 {
            eprintln!("skipped the refusal: running as root");
            let _ = std::fs::remove_dir_all(&d);
            return;
        }
        std::fs::remove_file(d.join("state/state.json")).unwrap();
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o555)).unwrap();
        let mut x = Executor::new(cfg(), host()).unwrap();
        // A hand-off for a person to write, never a procedure to apply.
        let s = x.submit_from(&plan("pp-2"), &[], None).unwrap();
        assert_eq!(s.reasons, ["executor_cannot_write".to_string()]);
        assert!(x.state("pp-2").is_none());
        let f = x.hand_off("pp-2").unwrap();
        assert_eq!(f.causes, [FILE_STEP_NEEDS_HELPER.to_string()]);
        // Nothing written in the folder.
        assert_eq!(std::fs::read_dir(&app).unwrap().count(), 0);
        std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_ephemeral_range_path_can_be_set() {
        let d = tmp("range");
        let mut h = host(&d, d.join("status"));
        let p = d.join("range");
        std::fs::write(&p, "20000 30000\n").unwrap();
        h.set_port_range(p);
        assert_eq!(h.ephemeral_port_range(), (20000, 30000));
        h.set_port_range(d.join("missing"));
        assert_eq!(h.ephemeral_port_range(), (32768, 60999));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The executor links pezate-healthcheck's library for `read_profile`
    /// only: that library must hold no HTTP or program-running code (they
    /// are in its binary), and its dependencies none either.
    #[test]
    fn the_healthcheck_library_links_no_http_code() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../pezate-healthcheck");
        let lib = std::fs::read_to_string(root.join("src/lib.rs")).unwrap();
        // Its modules: the profile rules, the fixed list of failure
        // reasons (strings only), and its tests. (The profile
        // format names an address type for the HTTP check; that is data,
        // never a socket.)
        let mods: Vec<&str> = lib
            .lines()
            .map(str::trim)
            .filter(|l| l.starts_with("mod ") || l.starts_with("pub mod "))
            .collect();
        assert_eq!(
            mods,
            ["pub mod profile;", "pub mod reason;", "mod lib_tests;"]
        );
        let i = lib.find("mod lib_tests;").unwrap();
        assert!(lib[..i].trim_end().ends_with("#[cfg(test)]"));
        for f in ["lib.rs", "profile.rs", "reason.rs"] {
            let src = std::fs::read_to_string(root.join("src").join(f)).unwrap();
            for bad in [
                "mod http",
                "mod launch",
                "http::",
                "launch::",
                "TcpStream",
                "UdpSocket",
                "UnixStream",
                "TcpListener",
                "ToSocketAddrs",
                "std::process",
                "Command::new",
            ] {
                assert!(!src.contains(bad), "{f} uses {bad}");
            }
        }
        // Its dependencies: no HTTP client among them.
        let toml = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
        let deps: Vec<&str> = toml
            .split("[dependencies]")
            .nth(1)
            .unwrap()
            .split("\n[")
            .next()
            .unwrap()
            .lines()
            .filter_map(|l| l.split_once('=').map(|(k, _)| k.trim()))
            .collect();
        assert_eq!(deps, ["rustix", "serde", "toml"]);
        assert!(!toml.contains("[target."), "target-specific dependencies");
        assert!(!toml.contains("[build-dependencies]"));
    }
}

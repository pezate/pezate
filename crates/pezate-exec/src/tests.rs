// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

#![allow(clippy::panic, clippy::unwrap_used, clippy::expect_used)]

use super::*;
use pezate_plan_model::{FileStep, PackageStep, UnitStep};
use ssh_key::{private::Ed25519Keypair, HashAlg, LineEnding, PrivateKey};

const HOST: &str = "0123456789abcdef0123456789abcdef";
const INV: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The wait for the second health check in these tests.
const SECOND_CHECK: u64 = 300;
/// The subvolume ID of the rollback's target (snapshot 43).
const TARGET_ID: u64 = 301;
/// `/` after a reboot onto the target.
const ON_TARGET: (u64, &str) = (TARGET_ID, "/@/.snapshots/43/snapshot");

#[derive(Default)]
struct Fake {
    now: String,
    ids: u32,
    inventory: String,
    installed: Vec<(String, String)>,
    held: Vec<String>,
    /// Names installed for several architectures with different versions.
    ambiguous: Vec<String>,
    /// Names the package manager left part way, with the state.
    partway: Vec<(String, crate::PartwayState)>,
    /// How many times the package state was read.
    package_reads: std::cell::Cell<u32>,
    /// Extra package the resolver pulls in (to simulate a changed answer).
    extra: Option<Change>,
    fail_on: Option<&'static str>,
    rollback_result: Option<Rollback>,
    log: Vec<String>,
    /// Existing executable files.
    executables: Vec<String>,
    /// Paths outside the snapshot.
    outside: Vec<String>,
    /// Paths the executor itself cannot write ([`Host::file_writable`]).
    unwritable: Vec<String>,
    /// Existing regular files with an extended attribute other than the
    /// SELinux label, or whose names cannot be listed
    /// ([`FileInfo::other_xattr`]).
    xattr: Vec<String>,
    /// Paths whose file or folder has an SELinux label
    /// ([`Host::file_selinux_labelled`]).
    labelled: Vec<String>,
    /// When set, [`Host::file_selinux_labelled`] fails with this code.
    label_error: Option<&'static str>,
    /// The paths [`Host::file_selinux_labelled`] was asked about.
    label_asked: std::cell::RefCell<Vec<String>>,
    /// When set, [`Host::file_writable`] fails with this code.
    writable_error: Option<&'static str>,
    /// When set, every write fails with this code.
    write_error: Option<&'static str>,
    saved: Vec<u8>,
    /// Stop the run here: persist fails from this call on.
    crash_after_persists: Option<u32>,
    /// The last persist failed. A rollback started then had no record
    /// (`rolling_back` not saved): the fake panics.
    last_persist_failed: bool,
    /// Directories in the root subvolume.
    inside: Vec<String>,
    /// Directories that cannot be measured.
    unmeasured: Vec<String>,
    /// Directories the executor's sandbox hides ([`SANDBOX_HIDDEN`]).
    hidden: Vec<String>,
    /// Directories on another device of an unknown type
    /// ([`FS_TYPE_UNKNOWN`]).
    other_fs: Vec<String>,
    /// Directories on another device that keeps its data apart
    /// ([`FS_OWN_STORAGE`]: NFS, tmpfs, ...).
    own_storage: Vec<String>,
    /// Directories that do not exist.
    missing: Vec<String>,
    /// `/` is not btrfs: every directory not listed above answers
    /// `Unknown(ROOT_NOT_BTRFS)` (a local file system).
    root_not_btrfs: bool,
    /// The boot id.
    boot: String,
    /// The default and booted snapshots; `None` fails the read.
    position: Option<SnapshotPosition>,
    /// The default the rollback reported.
    reported_target: Option<String>,
    /// Its subvolume ID, as reported with it.
    reported_target_id: Option<u64>,
    /// The code of a failed rollback; `None`: `rollback_failed`.
    rollback_error: Option<&'static str>,
    /// What [`Host::rollback_left_behind`] answers.
    left_behind: (Option<Vec<u32>>, Option<&'static str>),
    /// The subvolume [`Host::root_subvolume`] answers, when set (else ID
    /// 256, `/@`).
    root: Option<(u64, &'static str)>,
    /// The state of the first procedure in every save, in order.
    first_states: Vec<String>,
    /// The first procedure's `units_restarted_outside` in the save the
    /// last rollback started after.
    outside_at_rollback: Option<serde_json::Value>,
    /// When set, every check fails with this code.
    check_code: Option<&'static str>,
    /// `config_test` profiles whose check fails, with the code.
    profile_fails: Vec<(String, &'static str)>,
    /// The marks a passed `unit_inactive` check of a unit gives.
    inactive_marks: Vec<(String, Vec<&'static str>)>,
    /// The marks of the last check, until taken.
    last_marks: Vec<&'static str>,
    /// The `processes_read` word a passed `unit_inactive` check of a unit
    /// gives ([`Host::take_processes_read`]).
    inactive_processes: Vec<(String, &'static str)>,
    /// The `processes_read` word of the last check, until taken.
    last_processes: Option<&'static str>,
    /// Units whose stop is seen to end `failed` ([`Host::take_stop_ended_failed`]).
    stop_ends_failed: Vec<String>,
    /// The last stop ended `failed`, until taken.
    stop_failed: bool,
    /// Every [`Host::kept_check_marks`], as given.
    kept: Vec<(String, Vec<&'static str>)>,
    /// Every [`Host::failed_units_excused`], as given.
    excused: Vec<FailedUnitsExcused>,
    /// Every [`Host::failed_units_new`], as given.
    failed_new: Vec<FailedUnitsNew>,
    /// Every [`Host::failed_units_names_notice`], as given.
    names_notices: Vec<FailedNamesNotice>,
    /// Every check asked for, as `kind:name-or-profile-or-port`, failed
    /// or not.
    checked: Vec<String>,
    /// Facts put on every upgrade the resolver returns.
    origin: Option<origin::Origin>,
    files: Option<origin::FilesCheck>,
    pins_by_pattern: bool,
    /// The `.service` units each package ships.
    pkg_units: Vec<(String, Vec<String>)>,
    /// The units active now.
    active: Vec<String>,
    /// The ports listening now.
    ports: Vec<u16>,
    /// systemd's failed-unit count now.
    failed: u32,
    /// The units whose `ActiveState` is `failed` now.
    failed_names: Vec<String>,
    /// What [`Host::own_fetch_state`] answers; `None` as a host that
    /// cannot tell.
    own_fetch: Option<OwnFetchState>,
    /// Called after each [`Host::own_fetch_state`] (the count may move
    /// between the reads).
    on_own_fetch: Option<fn(&mut Fake)>,
    /// How many times [`Host::own_fetch_state`] was asked.
    own_fetch_asked: u32,
    /// [`Host::failed_unit_names`] lists `failed_names`; otherwise it
    /// gives `None`, as a host that cannot list them.
    list_failed: bool,
    /// The `[healthcheck]` settings hash now; empty: `sha256:settings`.
    settings: String,
    /// A profile's file hash now; not listed: `sha256:<name>`.
    profile_hash: Vec<(String, String)>,
    /// When set, this fact cannot be measured (`package_units`,
    /// `unit_active`, `listening_ports`, `failed_units`,
    /// `failed_unit_names`, `settings` or `profile`).
    fact_error: Option<&'static str>,
    /// The profile lists the definitions were read for, in order.
    defs_asked: Vec<String>,
    /// Called after a successful apply (the machine changes under it).
    on_apply: Option<fn(&mut Fake)>,
    /// Units on their way up (`activating`, `reloading`, `refreshing`).
    starting: Vec<String>,
    /// Units on their way down (`deactivating`).
    stopping: Vec<String>,
    /// One-shot services and whether their last run succeeded.
    oneshot: Vec<(String, bool)>,
    /// Units a restart does not bring up.
    fail_start: Vec<String>,
    /// The last start of each unit, on a counter.
    started: Vec<(String, u64)>,
    starts: u64,
    /// The seconds slept, in order.
    slept: Vec<u64>,
    /// Called at every sleep.
    on_sleep: Option<fn(&mut Fake)>,
    /// The ephemeral range; `None`: the kernel's default.
    ephemeral: Option<(u16, u16)>,
    /// A package manager is at work.
    busy: bool,
    /// When set, whether one is at work cannot be told.
    busy_error: Option<&'static str>,
    /// How many times the busy check ran.
    busy_asked: u32,
    /// Packages dpkg left part-way ([`Host::dpkg_interrupted`]).
    dpkg_interrupted: u32,
    /// When set, whether dpkg was interrupted cannot be told.
    dpkg_interrupted_error: Option<&'static str>,
    /// The recorded snapshot is gone ([`Host::check_snapshot`] fails).
    snapshot_gone: bool,
    /// The apply changes the packages, then fails with this code (as one
    /// stopped halfway).
    apply_error: Option<&'static str>,
    /// The inventory hash of each package state [`Host::resolve_checked`]
    /// was given.
    checked_with: std::cell::RefCell<Vec<String>>,
    /// The next failed apply says PackageKit never finished.
    unsettled: bool,
    /// The waits for the package manager reported.
    waits: Vec<PackageManagerWait>,
    /// The scripts stored, by plan id, in order.
    stored_scripts: Vec<(String, Vec<u8>)>,
    /// The plan ids whose stored scripts the executor removed, in order.
    removed_scripts: Vec<String>,
    /// Removing stored scripts fails (and removes nothing).
    remove_scripts_fails: bool,
    /// Whether the active services' timestamps can be read; off: the
    /// trait's default (no report).
    timestamps: bool,
    /// When set, reading them fails with this code.
    timestamps_error: Option<&'static str>,
    /// How many times they were read.
    timestamp_reads: u32,
    /// The code [`Host::snapshot_access`] fails with; `None` allows.
    access_error: Option<&'static str>,
    /// How many times [`Host::snapshot_access`] was asked.
    access_asked: u32,
    /// When set, [`Host::root_subvolume`] fails with this code; otherwise
    /// it answers ID 256, `/@` (a stock Ubuntu).
    root_unclear: Option<&'static str>,
    /// How many times [`Host::root_subvolume`] was asked.
    root_asked: std::cell::Cell<u32>,
    /// No `btrfs` program ([`Host::btrfs_present`] says no).
    btrfs_missing: bool,
    /// How many times [`Host::btrfs_present`] was asked.
    btrfs_asked: std::cell::Cell<u32>,
    /// When set, [`Host::boot_config`] refuses with it.
    boot_finding: Option<BootFinding>,
    /// How many times [`Host::boot_config`] was asked.
    boot_asked: std::cell::Cell<u32>,
    /// The boot class of each package ([`Host::package_boot_class`]);
    /// unlisted: none.
    boot_class: Vec<(String, &'static str)>,
    /// Packages whose file list cannot be read.
    boot_files_unreadable: Vec<String>,
    /// The packages [`Host::package_boot_class`] was asked about, with the
    /// architecture.
    boot_class_asked: std::cell::RefCell<Vec<(String, Option<String>)>>,
    /// The running kernel after a reboot; `None`: a plain release with its
    /// modules there.
    kernel: Option<Result<RunningKernel, &'static str>>,
    /// What [`Host::installed_kernel_images`] answers: the images, unless
    /// `kernel_images_error` gives the code of a failed read.
    kernel_images: Vec<(String, String)>,
    kernel_images_error: Option<&'static str>,
    /// What [`Host::logged_rollback`] answers when set: the event, none,
    /// or the code of a log that cannot be read. Unset: a `rolled_back`
    /// event with `reported_target` and `reported_target_id`, as the
    /// daemon's log holds for the switch this fake reports.
    logged: Option<Result<Option<LoggedRollback>, &'static str>>,
    /// The plan hashes [`Host::logged_rollback`] was asked about.
    logged_asked: std::cell::RefCell<Vec<String>>,
    /// What [`Host::boot_inventory`] answers; `None` is the trait's
    /// default (not taken).
    boot_inv: Option<Result<String, &'static str>>,
    /// [`BootInventory::partial`] of a look [`Fake::boot_inv`] answers.
    boot_inv_partial: bool,
    boot_inv_asked: std::cell::Cell<u32>,
    /// What [`Host::auto_policy`] answers; `None` is the trait's default
    /// (automatic approval not asked for).
    auto_policy: Option<Result<auto::PolicyInForce, &'static str>>,
    /// Each readiness of the gate told ([`Host::auto_gate_seen`]), in
    /// order.
    gate_seen: Vec<bool>,
    /// The diff backup: what each of its calls answers and what they did.
    diff: DiffFake,
    /// `NRestarts` and `InvocationID` of services
    /// ([`Host::unit_restarts`]); a `.service` not listed answers 0 and
    /// no run, any other unit has no counter.
    restart_counts: Vec<(String, u32, Option<String>)>,
    /// [`Host::unit_restarts`] answers as a host that cannot tell.
    restarts_not_told: bool,
    /// Reading a restart counter fails with this code.
    restarts_error: Option<&'static str>,
    /// The units whose restart counter was read, in order.
    restarts_read: Vec<String>,
    /// The current run (`InvocationID`) of units
    /// ([`Host::unit_invocation`]); a unit not listed has none.
    invocations: Vec<(String, String)>,
    /// Reading the run of these units fails.
    invocation_errors: Vec<String>,
    /// The units whose run was read, in order.
    invocations_read: Vec<String>,
}

/// The fake's diff backup helper.
#[derive(Default)]
struct DiffFake {
    /// [`Host::diff_probe`] fails with this word.
    probe: Option<&'static str>,
    /// [`Host::diff_probe`] finds a snapshot method available too.
    snapshot_available: bool,
    /// [`Host::diff_facts`]; `None` answers one plain package per change.
    facts: Option<Vec<diff::PackageFacts>>,
    /// The save's code (`saved` by default) and words.
    save: Option<(&'static str, Vec<String>)>,
    /// The restore's code (`restored` by default) and whether verified.
    restore: Option<(&'static str, bool)>,
    /// The restore leaves the packages at these versions (by default at
    /// the versions before the apply).
    after_restore: Option<Vec<(String, String)>>,
    /// The versions before the apply, as the save saw them.
    before: Vec<(String, String)>,
    /// What the fetch does to the installed versions (another program
    /// at work between the save and the apply).
    on_fetch: Option<fn(&mut Fake)>,
    /// What happens right after the save (another program at work
    /// between the copy and the apply).
    on_save: Option<fn(&mut Fake)>,
    /// The calls, in order: `fetch`, `save <id>`, `restore <id>`.
    calls: Vec<String>,
    /// The save's input.
    input: Option<diff::SaveInput>,
}

impl Fake {
    fn new() -> Fake {
        Fake {
            now: "2026-11-21T04:00:00Z".into(),
            inventory: INV.into(),
            installed: vec![("openssl".into(), "3.0.13-0ubuntu3.1".into())],
            rollback_result: Some(Rollback::Done),
            boot: "boot-1".into(),
            position: position(Some("43"), Some("41")),
            reported_target: Some("43".into()),
            reported_target_id: Some(TARGET_ID),
            // Running before any plan, as after a restart of the executor.
            active: vec!["nginx.service".into()],
            ..Fake::default()
        }
    }
    fn version(&self, name: &str) -> Option<String> {
        self.installed
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
    }
    fn fact(&self, what: &'static str) -> Result<(), HostError> {
        if self.fact_error == Some(what) {
            Err(HostError {
                code: "fact_unreadable",
            })
        } else {
            Ok(())
        }
    }
    fn fail(&self, what: &'static str) -> Result<(), HostError> {
        if self.fail_on == Some(what) {
            Err(HostError {
                code: "fake_failure",
            })
        } else {
            Ok(())
        }
    }
}

impl Host for Fake {
    fn now(&self) -> String {
        self.now.clone()
    }
    fn diff_probe(&mut self) -> Result<diff::Probe, &'static str> {
        self.diff.probe.map_or(
            Ok(diff::Probe {
                snapshot_available: self.diff.snapshot_available,
            }),
            Err,
        )
    }
    fn diff_facts(&self, res: &Resolution) -> Result<Vec<diff::PackageFacts>, HostError> {
        Ok(self.diff.facts.clone().unwrap_or_else(|| {
            res.changes
                .iter()
                .map(|c| diff::PackageFacts {
                    name: c.name.clone(),
                    arch: c.arch.clone(),
                    source: c.name.clone(),
                    priority: Some("optional".into()),
                    conffiles: 1,
                    ..diff::PackageFacts::default()
                })
                .collect()
        }))
    }
    fn diff_fetch(&mut self, _res: &Resolution) -> Result<(), HostError> {
        self.diff.calls.push("fetch".into());
        if let Some(f) = self.diff.on_fetch {
            f(self);
        }
        Ok(())
    }
    fn diff_save(&mut self, input: &diff::SaveInput) -> Result<diff::SaveResult, HostError> {
        self.diff.calls.push(format!("save {}", input.plan_id));
        self.diff.input = Some(input.clone());
        let res: Resolution = serde_json::from_slice(&input.resolution).unwrap();
        let (code, words) = self.diff.save.clone().unwrap_or(("saved", Vec::new()));
        self.diff.before = self.installed.clone();
        if let Some(f) = self.diff.on_save {
            f(self);
        }
        Ok(diff::SaveResult {
            v: 1,
            plan_id: input.plan_id.clone(),
            code: code.into(),
            detail: None,
            words,
            ledger_sha256: (code == "saved").then(|| "ab".repeat(32)),
            debs: u32::try_from(res.changes.len()).unwrap(),
            conffiles: u32::try_from(res.changes.len()).unwrap(),
            kept_none: Vec::new(),
            at: self.now.clone(),
        })
    }
    fn diff_restore(&mut self, plan_id: &str) -> Result<diff::RestoreResult, HostError> {
        self.diff.calls.push(format!("restore {plan_id}"));
        let (code, verified) = self.diff.restore.unwrap_or(("restored", true));
        if code == "restored" {
            self.installed = self
                .diff
                .after_restore
                .clone()
                .unwrap_or_else(|| self.diff.before.clone());
        }
        Ok(diff::RestoreResult {
            v: 1,
            plan_id: plan_id.into(),
            code: code.into(),
            detail: None,
            words: Vec::new(),
            by_hand: false,
            uid: None,
            sudo_uid: None,
            ledger_sha256: Some("ab".repeat(32)),
            packages: 1,
            conffiles_written: 1,
            conffiles_kept: 0,
            verified,
            names: Vec::new(),
            journal: true,
            at: self.now.clone(),
        })
    }
    fn random_id(&mut self) -> Result<String, HostError> {
        self.ids += 1;
        Ok(format!("{:032x}", self.ids))
    }
    fn packages(&self) -> Result<Packages, HostError> {
        self.package_reads.set(self.package_reads.get() + 1);
        Ok(Packages {
            inventory_hash: self.inventory.clone(),
            installed: self
                .installed
                .iter()
                .filter(|(n, _)| !self.ambiguous.contains(n))
                .cloned()
                .collect(),
            ambiguous: self.ambiguous.clone(),
            held: self.held.clone(),
            partway: self.partway.iter().cloned().collect(),
        })
    }
    fn resolve(&self, ups: &[(String, String)]) -> Result<Resolution, HostError> {
        let mut changes: Vec<Change> = ups
            .iter()
            .map(|(n, to)| Change {
                name: n.clone(),
                arch: "amd64".into(),
                from: self.version(n),
                to: Some(to.clone()),
                origin: self.version(n).and(self.origin.clone()),
                files: self.version(n).and(self.files.clone()),
            })
            .collect();
        changes.extend(self.extra.clone());
        Ok(Resolution {
            changes,
            pins_by_pattern: self.pins_by_pattern,
        })
    }
    fn resolve_checked(
        &self,
        ups: &[(String, String)],
        pkgs: &Packages,
    ) -> Result<Resolution, HostError> {
        self.checked_with
            .borrow_mut()
            .push(pkgs.inventory_hash.clone());
        self.resolve(ups)
    }
    fn snapshot(&mut self) -> Result<String, HostError> {
        self.fail("snapshot")?;
        self.log.push("snapshot".into());
        Ok("snap-1".into())
    }
    fn snapshot_access(&mut self) -> Result<(), HostError> {
        self.access_asked += 1;
        match self.access_error {
            Some(code) => Err(HostError { code }),
            None => Ok(()),
        }
    }
    fn apply(&mut self, res: &Resolution) -> Result<(), HostError> {
        self.fail("apply")?;
        for c in &res.changes {
            if let Some(to) = &c.to {
                if self.fail_on == Some("wrong_version") {
                    continue;
                }
                self.installed.retain(|(n, _)| n != &c.name);
                self.installed.push((c.name.clone(), to.clone()));
            }
        }
        self.log.push(format!("apply {}", res.changes.len()));
        if let Some(f) = self.on_apply {
            f(self);
        }
        if let Some(code) = self.apply_error {
            return Err(HostError { code });
        }
        Ok(())
    }
    fn package_manager_busy(&mut self) -> Result<bool, HostError> {
        self.busy_asked += 1;
        if let Some(code) = self.busy_error {
            return Err(HostError { code });
        }
        Ok(self.busy)
    }
    fn dpkg_interrupted(&self) -> Result<u32, HostError> {
        match self.dpkg_interrupted_error {
            Some(code) => Err(HostError { code }),
            None => Ok(self.dpkg_interrupted),
        }
    }
    fn apply_unsettled(&mut self) -> bool {
        std::mem::take(&mut self.unsettled)
    }
    fn package_manager_waited(&mut self, wait: &PackageManagerWait) {
        self.log.push(format!("waited {}", wait.result));
        self.waits.push(wait.clone());
    }
    fn hold(&mut self, name: &str, hold: bool) -> Result<(), HostError> {
        self.log.push(format!("hold {name} {hold}"));
        Ok(())
    }
    fn unit(&mut self, action: UnitAction, name: &str) -> Result<(), HostError> {
        self.fail("unit")?;
        self.log.push(format!("unit {action:?} {name}"));
        self.stop_failed =
            action == UnitAction::Stop && self.stop_ends_failed.iter().any(|u| u == name);
        if action == UnitAction::Stop {
            self.active.retain(|u| u != name);
        } else if !self.fail_start.iter().any(|u| u == name) {
            // A restart or reload runs it; a one-shot ends at once.
            self.starts += 1;
            self.started.retain(|(u, _)| u != name);
            self.started.push((name.to_string(), self.starts));
            if !self.oneshot.iter().any(|(u, _)| u == name)
                && !self.active.iter().any(|u| u == name)
            {
                self.active.push(name.to_string());
            }
        }
        Ok(())
    }
    fn file_info(&self, path: &str) -> Result<FileInfo, HostError> {
        let exe = self.executables.iter().any(|p| p == path);
        let xattr = self.xattr.iter().any(|p| p == path);
        Ok(FileInfo {
            exists: exe || xattr,
            executable: exe,
            in_snapshot: !self.outside.iter().any(|p| path.starts_with(p.as_str())),
            other_xattr: xattr,
        })
    }
    fn file_writable(&self, path: &str) -> Result<bool, HostError> {
        if let Some(code) = self.writable_error {
            return Err(HostError { code });
        }
        Ok(!self.unwritable.iter().any(|p| p == path))
    }
    fn file_selinux_labelled(&self, path: &str) -> Result<bool, HostError> {
        self.label_asked.borrow_mut().push(path.to_string());
        if let Some(code) = self.label_error {
            return Err(HostError { code });
        }
        Ok(self.labelled.iter().any(|p| p == path))
    }
    fn root_subvolume(&self) -> Result<RootSubvolume, HostError> {
        self.root_asked.set(self.root_asked.get() + 1);
        if let Some(code) = self.root_unclear {
            return Err(HostError { code });
        }
        let (id, path) = self.root.unwrap_or((256, "/@"));
        RootSubvolume::new(id, path).ok_or(HostError { code: "bad_fake" })
    }
    fn btrfs_present(&self) -> bool {
        self.btrfs_asked.set(self.btrfs_asked.get() + 1);
        !self.btrfs_missing
    }
    fn boot_config(&self) -> Result<(), BootFinding> {
        self.boot_asked.set(self.boot_asked.get() + 1);
        self.boot_finding.map_or(Ok(()), Err)
    }
    fn package_boot_class(
        &self,
        name: &str,
        arch: Option<&str>,
    ) -> Result<Option<&'static str>, HostError> {
        self.boot_class_asked
            .borrow_mut()
            .push((name.to_string(), arch.map(str::to_string)));
        if self.boot_files_unreadable.iter().any(|n| n == name) {
            return Err(HostError {
                code: "dpkg_list_unreadable",
            });
        }
        Ok(self
            .boot_class
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, c)| *c))
    }
    fn running_kernel(&self) -> Result<RunningKernel, HostError> {
        match &self.kernel {
            None => Ok(RunningKernel {
                release: "6.8.0-48-generic".into(),
                modules: true,
            }),
            Some(Ok(k)) => Ok(k.clone()),
            Some(Err(code)) => Err(HostError { code }),
        }
    }
    fn boot_inventory(&self) -> Result<BootInventory, HostError> {
        self.boot_inv_asked.set(self.boot_inv_asked.get() + 1);
        match &self.boot_inv {
            None => Err(HostError {
                code: "boot_inventory_not_taken",
            }),
            Some(Ok(h)) => Ok(BootInventory {
                summary: h.clone(),
                partial: self.boot_inv_partial,
            }),
            Some(Err(code)) => Err(HostError { code }),
        }
    }
    fn installed_kernel_images(&self) -> Result<Vec<(String, String)>, HostError> {
        match self.kernel_images_error {
            Some(code) => Err(HostError { code }),
            None => Ok(self.kernel_images.clone()),
        }
    }
    fn write_file(&mut self, path: &str, _: Option<&str>, _: &str) -> Result<(), HostError> {
        if let Some(code) = self.write_error {
            return Err(HostError { code });
        }
        self.log.push(format!("write {path}"));
        Ok(())
    }
    fn check(&mut self, c: &CheckStep) -> Result<(), HostError> {
        let what = c
            .name
            .clone()
            .or_else(|| c.profile.clone())
            .or_else(|| c.port.map(|p| p.to_string()))
            .unwrap_or_default();
        let kind = serde_json::to_value(c.kind).unwrap();
        self.last_marks.clear();
        self.last_processes = None;
        self.checked
            .push(format!("{}:{what}", kind.as_str().unwrap_or("")));
        // Given even when the check then fails: the executor keeps marks
        // of a pass only.
        if c.kind == plan::CheckKind::UnitInactive {
            if let Some((_, m)) = self
                .inactive_marks
                .iter()
                .find(|(u, _)| Some(u) == c.name.as_ref())
            {
                self.last_marks.clone_from(m);
            }
            self.last_processes = self
                .inactive_processes
                .iter()
                .find(|(u, _)| Some(u) == c.name.as_ref())
                .map(|(_, w)| *w);
        }
        self.fail("check")?;
        if let Some(code) = self.check_code {
            return Err(HostError { code });
        }
        if c.kind == plan::CheckKind::ConfigTest {
            if let Some((_, code)) = self
                .profile_fails
                .iter()
                .find(|(p, _)| Some(p) == c.profile.as_ref())
            {
                return Err(HostError { code });
            }
        }
        self.log.push("check".into());
        Ok(())
    }
    fn take_check_marks(&mut self) -> Vec<&'static str> {
        std::mem::take(&mut self.last_marks)
    }
    fn take_processes_read(&mut self) -> Option<&'static str> {
        self.last_processes.take()
    }
    fn kept_check_marks(&mut self, unit: &str, marks: &[&'static str]) {
        self.kept.push((unit.to_string(), marks.to_vec()));
    }
    fn failed_units_excused(&mut self, e: &FailedUnitsExcused) {
        self.excused.push(e.clone());
    }
    fn failed_units_new(&mut self, e: &FailedUnitsNew) {
        self.failed_new.push(e.clone());
    }
    fn failed_units_names_notice(&mut self, n: &FailedNamesNotice) {
        self.names_notices.push(n.clone());
    }
    fn take_stop_ended_failed(&mut self) -> bool {
        std::mem::take(&mut self.stop_failed)
    }
    fn auto_policy(&mut self, _signers: &[Signer]) -> Result<auto::PolicyInForce, &'static str> {
        self.auto_policy.clone().unwrap_or(Err(auto::AUTO_MODE_OFF))
    }
    fn auto_gate_seen(&mut self, ready: bool) {
        self.gate_seen.push(ready);
    }
    fn package_units(&self, name: &str, arch: Option<&str>) -> Result<Vec<String>, HostError> {
        self.fact("package_units")?;
        // The transaction's changes carry their architecture.
        assert_eq!(arch, Some("amd64"), "{name}");
        Ok(self
            .pkg_units
            .iter()
            .filter(|(p, _)| p == name)
            .flat_map(|(_, u)| u.clone())
            .collect())
    }
    fn unit_status(&mut self, name: &str) -> Result<UnitStatus, HostError> {
        self.fact("unit_active")?;
        let has = |l: &[String]| l.iter().any(|u| u == name);
        let one = self.oneshot.iter().find(|(u, _)| u == name);
        Ok(UnitStatus {
            state: if has(&self.active) {
                UnitState::Active
            } else if has(&self.starting) {
                UnitState::Starting
            } else if has(&self.stopping) {
                UnitState::Stopping
            } else {
                UnitState::Inactive
            },
            failed: has(&self.failed_names),
            oneshot: one.is_some(),
            success: one.is_none_or(|(_, ok)| *ok),
            main_start: self
                .started
                .iter()
                .find(|(u, _)| u == name)
                .map_or(0, |(_, n)| *n),
        })
    }
    fn unit_restarts(&mut self, name: &str) -> Result<RestartRead, HostError> {
        self.restarts_read.push(name.to_string());
        if let Some(code) = self.restarts_error {
            return Err(HostError { code });
        }
        if self.restarts_not_told {
            return Ok(RestartRead::NotTold);
        }
        if !name.ends_with(".service") {
            return Ok(RestartRead::NoCounter);
        }
        let (restarts, invocation) = self
            .restart_counts
            .iter()
            .find(|(u, _, _)| u == name)
            .map_or((0, None), |(_, n, i)| (*n, i.clone()));
        Ok(RestartRead::Counted(RestartCount {
            restarts,
            invocation,
        }))
    }
    fn unit_invocation(&mut self, name: &str) -> Result<Option<String>, HostError> {
        self.invocations_read.push(name.to_string());
        if self.invocation_errors.iter().any(|u| u == name) {
            return Err(HostError {
                code: "systemd_call_failed",
            });
        }
        Ok(self
            .invocations
            .iter()
            .find(|(u, _)| u == name)
            .map(|(_, i)| i.clone()))
    }
    fn ephemeral_port_range(&self) -> (u16, u16) {
        self.ephemeral.unwrap_or(DEFAULT_EPHEMERAL_PORTS)
    }
    fn sleep(&mut self, secs: u64) {
        self.slept.push(secs);
        let now = pezate_ipc::utc::parse(&self.now).unwrap();
        self.now = pezate_ipc::utc::format(now + secs as i64);
        if let Some(f) = self.on_sleep {
            f(self);
        }
    }
    fn listening_ports(&mut self) -> Result<Vec<u16>, HostError> {
        self.fact("listening_ports")?;
        Ok(self.ports.clone())
    }
    fn failed_units(&mut self) -> Result<u32, HostError> {
        self.fact("failed_units")?;
        Ok(self.failed)
    }
    fn own_fetch_state(&mut self) -> Result<Option<OwnFetchState>, HostError> {
        self.fact("own_fetch_state")?;
        self.own_fetch_asked += 1;
        let st = self.own_fetch;
        if let Some(f) = self.on_own_fetch {
            f(self);
        }
        Ok(st)
    }
    fn failed_unit_names(&mut self, max: usize) -> Result<Option<FailedUnitList>, HostError> {
        self.fact("failed_unit_names")?;
        if !self.list_failed {
            return Ok(None);
        }
        let mut names = self.failed_names.clone();
        names.sort();
        names.dedup();
        let truncated = names.len() > max;
        names.truncate(max);
        Ok(Some(FailedUnitList { names, truncated }))
    }
    fn healthcheck_definitions(&mut self, profiles: &[String]) -> Definitions {
        self.defs_asked.push(format!("defs {}", profiles.join(",")));
        let settings = if self.settings.is_empty() {
            "sha256:settings".to_string()
        } else {
            self.settings.clone()
        };
        Definitions {
            settings: self.fact("settings").map(|()| settings),
            profiles: profiles
                .iter()
                .map(|n| {
                    let h = self
                        .profile_hash
                        .iter()
                        .find(|(p, _)| p == n)
                        .map_or_else(|| format!("sha256:{n}"), |(_, h)| h.clone());
                    (n.clone(), self.fact("profile").map(|()| h))
                })
                .collect(),
        }
    }
    fn rollback(&mut self, snap: &str) -> Result<Rollback, HostError> {
        assert!(
            !self.last_persist_failed,
            "rollback of {snap} started although rolling_back was not saved"
        );
        // The last save before the helper starts says `rolling_back`.
        let last: serde_json::Value = serde_json::from_slice(&self.saved).unwrap_or_default();
        assert!(
            last["plans"]
                .as_array()
                .is_some_and(|ps| ps.iter().any(|p| p["state"] == "rolling_back")),
            "rollback of {snap} started after a save without rolling_back"
        );
        self.outside_at_rollback = Some(last["plans"][0]["units_restarted_outside"].clone());
        self.log.push(format!("rollback {snap}"));
        self.rollback_result.ok_or(HostError {
            code: self.rollback_error.unwrap_or("rollback_failed"),
        })
    }
    fn check_snapshot(&mut self, _plan_id: &str, snap: &str) -> Result<(), HostError> {
        if self.snapshot_gone || snap != "snap-1" {
            return Err(HostError {
                code: "snapshot_not_found",
            });
        }
        Ok(())
    }
    fn same_subvolume_as_root(&self, path: &str) -> Placement {
        let has = |l: &[String]| l.iter().any(|p| p == path);
        if has(&self.unmeasured) {
            Placement::Unknown("fake")
        } else if has(&self.hidden) {
            Placement::Unknown(SANDBOX_HIDDEN)
        } else if has(&self.other_fs) {
            Placement::Unknown(FS_TYPE_UNKNOWN)
        } else if has(&self.own_storage) {
            Placement::Unknown(FS_OWN_STORAGE)
        } else if has(&self.missing) {
            Placement::Missing
        } else if self.root_not_btrfs {
            Placement::Unknown(ROOT_NOT_BTRFS)
        } else if has(&self.inside) {
            Placement::InsideRoot
        } else {
            Placement::Separate
        }
    }
    fn boot_id(&self) -> Result<String, HostError> {
        if self.boot.is_empty() {
            return Err(HostError { code: "no_boot_id" });
        }
        Ok(self.boot.clone())
    }
    fn snapshot_position(&mut self) -> Result<SnapshotPosition, HostError> {
        self.position.clone().ok_or(HostError {
            code: "position_unreadable",
        })
    }
    fn rollback_target(&mut self) -> Option<String> {
        self.reported_target.clone()
    }
    fn rollback_target_id(&mut self) -> Option<u64> {
        self.reported_target_id
    }
    fn rollback_left_behind(&mut self) -> (Option<Vec<u32>>, Option<&'static str>) {
        self.left_behind.clone()
    }
    fn logged_rollback(&self, plan_hash: &str) -> Result<Option<LoggedRollback>, HostError> {
        self.logged_asked.borrow_mut().push(plan_hash.to_string());
        match &self.logged {
            Some(got) => got.clone().map_err(|code| HostError { code }),
            None => Ok(Some(LoggedRollback {
                rolled_back: true,
                new_default: self.reported_target.clone(),
                new_default_id: self.reported_target_id,
                // The step-0 snapshot this fake always takes.
                snapshot: Some("snap-1".into()),
            })),
        }
    }
    fn persist(&mut self, state: &[u8]) -> Result<(), HostError> {
        if let Some(n) = &mut self.crash_after_persists {
            if *n == 0 {
                self.last_persist_failed = true;
                return Err(HostError { code: "disk" });
            }
            *n -= 1;
        }
        self.last_persist_failed = false;
        self.saved = state.to_vec();
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(state) {
            if let Some(st) = v["plans"][0]["state"].as_str() {
                self.first_states.push(st.to_string());
            }
        }
        Ok(())
    }
    fn store_scripts(&mut self, plan_id: &str, bytes: &[u8]) -> Result<(), HostError> {
        self.stored_scripts
            .push((plan_id.to_string(), bytes.to_vec()));
        Ok(())
    }
    fn remove_scripts(&mut self, plan_id: &str) -> Result<(), HostError> {
        if self.remove_scripts_fails {
            return Err(HostError {
                code: "scripts_remove_failed",
            });
        }
        self.removed_scripts.push(plan_id.to_string());
        self.stored_scripts.retain(|(id, _)| id != plan_id);
        Ok(())
    }
    fn load_scripts(&self, plan_id: &str) -> Result<Option<Vec<u8>>, HostError> {
        Ok(self
            .stored_scripts
            .iter()
            .rev()
            .find(|(id, _)| id == plan_id)
            .map(|(_, b)| b.clone()))
    }
    /// The active `.service` units, each with its last start on the
    /// counter (1 when never started here).
    fn active_service_timestamps(
        &mut self,
        max: usize,
    ) -> Result<Option<Vec<(String, u64)>>, HostError> {
        if !self.timestamps {
            return Err(HostError {
                code: UNIT_TIMESTAMPS_UNSUPPORTED,
            });
        }
        self.timestamp_reads += 1;
        if let Some(code) = self.timestamps_error {
            return Err(HostError { code });
        }
        let units: Vec<&String> = self
            .active
            .iter()
            .filter(|u| u.ends_with(".service"))
            .collect();
        if units.len() > max {
            return Ok(None);
        }
        Ok(Some(
            units
                .into_iter()
                .map(|u| {
                    let at = self
                        .started
                        .iter()
                        .find(|(n, _)| n == u)
                        .map_or(1, |(_, n)| *n + 1);
                    (u.clone(), at)
                })
                .collect(),
        ))
    }
}

struct Key(PrivateKey);

impl Key {
    fn new(seed: u8) -> Key {
        Key(PrivateKey::from(Ed25519Keypair::from_seed(&[seed; 32])))
    }
    fn signer(&self, name: &str) -> Signer {
        Signer::parse(name, &self.0.public_key().to_openssh().unwrap()).unwrap()
    }
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.0
            .sign(pezate_approval::NAMESPACE, HashAlg::Sha512, msg)
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
            .into_bytes()
    }
}

fn procedure(id: &str, extra: Vec<Step>) -> Vec<u8> {
    procedure_marked(id, extra, false)
}

/// [`procedure`] with its package step naming `pkg` in place of openssl,
/// for a test in which more than one procedure waits or is approved at
/// once: a newer procedure for the same package replaces the waiting one,
/// or is refused. The host must hold `pkg` ([`with_packages`]).
fn procedure_for(id: &str, pkg: &str, extra: Vec<Step>) -> Vec<u8> {
    let mut p = plan::parse(&procedure(id, extra)).unwrap();
    for s in &mut p.steps {
        if let Step::Package(s) = s {
            s.name = pkg.into();
        }
    }
    plan::canonical(&p).unwrap()
}

/// Allow `pkgs` and install them at the version [`procedure_for`]
/// records.
fn with_packages(x: &mut Executor<Fake>, pkgs: &[&str]) {
    for pkg in pkgs {
        if !x.cfg.package_allow.iter().any(|n| n == pkg) {
            x.cfg.package_allow.push((*pkg).to_string());
        }
        if x.host.version(pkg).is_none() {
            x.host
                .installed
                .push(((*pkg).to_string(), "3.0.13-0ubuntu3.1".into()));
        }
    }
}

/// A new host ([`Fake::new`]) that also holds the packages `x`'s host was
/// given ([`with_packages`]), at the versions they have there: the host
/// a restart of `x` finds.
fn fresh_host(x: &Executor<Fake>) -> Fake {
    let mut f = Fake::new();
    for (n, v) in &x.host.installed {
        if f.version(n).is_none() {
            f.installed.push((n.clone(), v.clone()));
        }
    }
    f
}

/// [`procedure`] with the planner's `notices_incomplete` set to `marked`.
fn procedure_marked(id: &str, extra: Vec<Step>, marked: bool) -> Vec<u8> {
    let mut steps = vec![
        Step::Snapshot {},
        Step::Package(PackageStep {
            action: PackageAction::Upgrade,
            name: "openssl".into(),
            from: "3.0.13-0ubuntu3.1".into(),
            to: Some("3.0.13-0ubuntu3.2".into()),
            cves: vec![],
        }),
    ];
    steps.extend(extra);
    let p = Procedure {
        schema: plan::SCHEMA.into(),
        plan_id: id.into(),
        host_id: HOST.into(),
        created_at: "2026-11-21T03:00:00Z".into(),
        expires_at: "2026-11-22T03:00:00Z".into(),
        inventory_hash: INV.into(),
        steps,
        explain: None,
        notices_incomplete: marked,
        osv_upstream_old_hours: None,
        affected_not_planned: None,
        fixed_unverified: Vec::new(),
        to_replaced: Vec::new(),
    };
    plan::canonical(&p).unwrap()
}

fn restart_nginx() -> Step {
    Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "nginx.service".into(),
    })
}

/// A step that needs the second stage (remote access). A restart, since a
/// stop of ssh is refused ([`crate::STOP_OF_PROTECTED_UNIT`]).
fn restart_ssh() -> Step {
    Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "ssh.service".into(),
    })
}

fn exec(rule: SecondSigner, keys: &[&Key]) -> Executor<Fake> {
    let signers = keys
        .iter()
        .enumerate()
        .map(|(i, k)| k.signer(&format!("k{i}.pub")))
        .collect();
    Executor::new(
        Config {
            host_id: HOST.into(),
            format: pezate_pkgver::Format::Deb,
            signers,
            second_signer: rule,
            max_pending: 32,
            file_allow: vec!["/etc/nginx".into(), "/srv".into(), "/etc".into()],
            unit_allow: vec![
                "nginx.service".into(),
                "ssh.service".into(),
                "sshd@x.service".into(),
                "NetworkManager.service".into(),
                "auditd.service".into(),
            ],
            // The packages the fixtures' package steps name.
            package_allow: [
                "openssl",
                "libssl3",
                "zlib1g",
                "postgresql-16",
                "linux-image-6.8.0-49-generic",
            ]
            .map(String::from)
            .to_vec(),
            packages_all_security: false,
            healthcheck_allow: vec!["nginx".into()],
            rollback_mode: RollbackMode::Auto,
            second_check_after: SECOND_CHECK,
            defaults: DefaultChecks::default(),
            restore_backend: RestoreBackend::Snapper,
            // The fixtures apply: a host declared PL1.
            protection_level: Declaration::Declared(ProtectionLevel::Pl1),
            custom_packages: CustomPackages::Mark,
        },
        Fake::new(),
    )
    .unwrap()
}

/// Move the fake clock on.
fn advance(x: &mut Executor<Fake>, secs: u64) {
    let now = pezate_ipc::utc::parse(&x.host.now).unwrap();
    x.host.now = pezate_ipc::utc::format(now + secs as i64);
}

/// Run the next procedure through its first check (it is then
/// `verifying`), let the second check come due and run it.
fn run_done(x: &mut Executor<Fake>) -> Outcome {
    let first = x.run_next().unwrap();
    assert_eq!(first.state, State::Verifying, "{:?}", first.reason);
    assert!(x.run_next().is_none(), "the second check ran early");
    advance(x, SECOND_CHECK);
    x.run_next().unwrap()
}

/// Submit `bytes` and expect a hand-off (stage 2): never a procedure to
/// apply. Returns the executor's causes, in order.
fn handed_off(x: &mut Executor<Fake>, bytes: &[u8]) -> Vec<String> {
    let s = x.submit_from(bytes, &[], None).unwrap();
    assert_eq!(s.stage, Some(ho::Stage::HandOff));
    let id = plan::parse(bytes).unwrap().plan_id;
    assert_eq!(x.state(&id), None, "never a procedure to apply");
    let h = x.hand_offs.iter().find(|h| h.plan_id == id).unwrap();
    assert_eq!(h.reasons, s.reasons);
    // The answer gives the causes as they are stored, for the planner's
    // note.
    assert_eq!(h.causes, s.causes);
    h.causes.clone()
}

/// Submit and give the auditor's answer (no marks).
fn submit(x: &mut Executor<Fake>, bytes: &[u8]) -> Result<(), Refused> {
    submit_marked(x, bytes, &[])
}

fn submit_marked(x: &mut Executor<Fake>, bytes: &[u8], marks: &[usize]) -> Result<(), Refused> {
    x.submit(bytes)?;
    let p = plan::parse(bytes).unwrap();
    x.audit_result(&p.plan_id, &plan::hash_bytes(bytes), &reviewed(marks))
}

/// A `reviewed` result marking these steps as a whole (`unclear`, line 0).
fn reviewed(steps: &[usize]) -> pezate_ipc::AuditResult {
    pezate_ipc::AuditResult {
        outcome: pezate_ipc::AuditOutcome::Reviewed,
        reason: None,
        marks: steps
            .iter()
            .map(|&s| pezate_ipc::AuditMark {
                step: s as u32,
                line: 0,
                kind: pezate_ipc::MarkKind::Unclear,
            })
            .collect(),
        request_sha256: None,
        answer_sha256: None,
    }
}

/// Show and sign stage 1.
fn approve1(x: &mut Executor<Fake>, id: &str, key: &Key) -> Result<State, Refused> {
    let shown = x.show(id)?;
    let sig = key.sign(shown.record.as_bytes());
    x.approve(id, &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
}

#[test]
fn happy_path() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done, "{:?}", out.reason);
    assert_eq!(
        x.host.log,
        ["snapshot", "apply 1", "unit Restart nginx.service"]
    );
    assert!(x.run_next().is_none());
}

/// A procedure the planner marked as made during a first fill is
/// accepted and runs the same steps as the same procedure unmarked: the
/// mark only tells the person, it changes nothing the executor does. The
/// mark written as `false` is not the canonical form and is refused.
#[test]
fn the_first_fill_mark_changes_nothing_applied() {
    let k = Key::new(1);
    let mut logs = Vec::new();
    for marked in [false, true] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        let b = procedure_marked("pp-1", vec![restart_nginx()], marked);
        assert_eq!(
            std::str::from_utf8(&b)
                .unwrap()
                .contains("\"notices_incomplete\":true"),
            marked
        );
        submit(&mut x, &b).unwrap();
        let shown = x.show("pp-1").unwrap();
        assert_eq!(shown.plan.as_bytes(), &b[..]);
        assert_eq!(shown.plan_hash, plan::hash_bytes(&b));
        assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
        let out = run_done(&mut x);
        assert_eq!(out.state, State::Done, "{:?}", out.reason);
        logs.push(x.host.log.clone());
    }
    assert_eq!(logs[0], logs[1]);
    let marked = String::from_utf8(procedure_marked("pp-2", vec![], true)).unwrap();
    let spelled_false = marked.replace(
        "\"notices_incomplete\":true",
        "\"notices_incomplete\":false",
    );
    assert_ne!(spelled_false, marked);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let refused = x.submit(spelled_false.as_bytes()).unwrap_err();
    assert_eq!(
        refused,
        no(plan::parse(spelled_false.as_bytes()).unwrap_err().code)
    );
    assert!(x.show("pp-2").is_err());
}

#[test]
fn acceptance_rules() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let file = |p: &str| {
        Step::File(FileStep {
            path: p.into(),
            before_sha256: None,
            content: "x".into(),
        })
    };
    assert_eq!(
        submit(&mut x, &procedure("pp-1", vec![file("/etc/sudoers.d/x")])),
        Err(no("refused_path"))
    );
    assert!(x
        .submit(&procedure("pp-1", vec![file("/etc/nginx/nginx.conf")]))
        .is_ok());
    assert_eq!(
        submit(&mut x, &procedure("pp-1", vec![])),
        Err(no("duplicate_plan_id"))
    );
    let other_host = String::from_utf8(procedure("pp-2", vec![]))
        .unwrap()
        .replace(HOST, &"f".repeat(32));
    assert_eq!(submit(&mut x, other_host.as_bytes()), Err(no("wrong_host")));
    x.host.now = "2026-11-22T03:00:00Z".into();
    assert_eq!(
        submit(&mut x, &procedure("pp-3", vec![])),
        Err(no("expired"))
    );
}

#[test]
fn signatures_bind_to_what_was_shown() {
    let k = Key::new(1);
    let stranger = Key::new(9);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    // Not shown yet.
    assert_eq!(
        x.approve("pp-1", "sha256:x", None, b""),
        Err(no("plan_hash_mismatch"))
    );
    let shown = x.show("pp-1").unwrap();
    let h = shown.plan_hash.clone();
    let t = shown.txn_hash.clone();
    // Wrong hashes, wrong key, signature over something else.
    assert_eq!(
        x.approve(
            "pp-1",
            &h,
            Some("sha256:other"),
            &k.sign(shown.record.as_bytes())
        ),
        Err(no("txn_hash_mismatch"))
    );
    assert_eq!(
        x.approve(
            "pp-1",
            &h,
            t.as_deref(),
            &stranger.sign(shown.record.as_bytes())
        ),
        Err(no("unknown_signer"))
    );
    assert_eq!(
        x.approve("pp-1", &h, t.as_deref(), &k.sign(b"something else")),
        Err(no("invalid_signature"))
    );
    // A show ten minutes later issues a new record; a signature over the
    // old one fails.
    let old = k.sign(shown.record.as_bytes());
    advance(&mut x, 600);
    let again = x.show("pp-1").unwrap();
    assert_ne!(again.record, shown.record);
    assert_eq!(
        x.approve("pp-1", &h, t.as_deref(), &old),
        Err(no("invalid_signature"))
    );
    let sig = k.sign(again.record.as_bytes());
    assert_eq!(
        x.approve("pp-1", &h, t.as_deref(), &sig).unwrap(),
        State::Approved
    );
    // Cannot approve twice.
    assert_eq!(
        x.approve("pp-1", &h, t.as_deref(), &sig),
        Err(no("not_pending"))
    );
}

#[test]
fn checks_just_before_running() {
    let k = Key::new(1);
    type Tweak = fn(&mut Fake);
    let cases: [(Tweak, State, &str); 5] = [
        (
            |f| f.inventory = "sha256:changed".into(),
            State::Invalid,
            "inventory_changed",
        ),
        (
            |f| f.installed[0].1 = "3.0.13-0ubuntu3.0".into(),
            State::Invalid,
            "installed_version_changed",
        ),
        (
            |f| {
                f.extra = Some(Change {
                    name: "libssl3".into(),
                    arch: "amd64".into(),
                    from: None,
                    to: Some("1".into()),
                    origin: None,
                    files: None,
                })
            },
            State::Invalid,
            "approval_does_not_match",
        ),
        (
            |f| f.held = vec!["openssl".into()],
            State::Invalid,
            "held_package_in_transaction",
        ),
        (
            |f| f.now = "2026-11-22T03:00:00Z".into(),
            State::Expired,
            "expired",
        ),
    ];
    for (tweak, state, reason) in cases {
        let mut x = exec(SecondSigner::Same, &[&k]);
        submit(&mut x, &procedure("pp-1", vec![])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        tweak(&mut x.host);
        let out = x.run_next().unwrap();
        assert_eq!((out.state, out.reason), (state, Some(reason)));
        assert!(x.host.log.is_empty(), "{reason}: nothing ran");
    }
}

#[test]
fn failures_roll_back() {
    let k = Key::new(1);
    let cases = [
        ("apply", Some(Rollback::Done), State::RolledBack, false),
        (
            "wrong_version",
            Some(Rollback::Done),
            State::RolledBack,
            false,
        ),
        (
            "unit",
            Some(Rollback::NeedsReboot),
            State::AwaitingReboot,
            true,
        ),
        ("check", None, State::NeedsAttention, true),
    ];
    for (fail, rb, state, pauses) in cases {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.fail_on = Some(fail);
        x.host.rollback_result = rb;
        let check = Step::Check(CheckStep {
            kind: plan::CheckKind::UnitActive,
            name: Some("nginx.service".into()),
            port: None,
            url: None,
            expect: None,
            profile: None,
        });
        submit(&mut x, &procedure("pp-1", vec![restart_nginx(), check])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        let out = x.run_next().unwrap();
        assert_eq!(out.state, state, "{fail}");
        assert_eq!(x.host.log.last().unwrap(), "rollback snap-1", "{fail}");
        assert_eq!(x.paused(), pauses, "{fail}");
    }
    // A failed rollback keeps the rollback's code as the reason; the
    // failure's own code is kept beside it.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.fail_on = Some("unit");
    x.host.rollback_result = None;
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some("rollback_failed"))
    );
    let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(saved["plans"][0]["failure"], "fake_failure");
    assert_eq!(saved["plans"][0]["reason"], "rollback_failed");
    // A failed snapshot means nothing changed: no rollback.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.fail_on = Some("snapshot");
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::Invalid);
    assert!(x.host.log.is_empty());
}

#[test]
fn second_stage() {
    let a = Key::new(1);
    let b = Key::new(2);
    for (rule, second_key, ok) in [
        (SecondSigner::Same, &a, true),
        (SecondSigner::Other, &a, false),
        (SecondSigner::Other, &b, true),
    ] {
        let mut x = exec(rule, &[&a, &b]);
        submit(
            &mut x,
            &procedure("pp-1", vec![restart_nginx(), restart_ssh()]),
        )
        .unwrap();
        let shown = x.show("pp-1").unwrap();
        assert_eq!(shown.marks.second_stage(), vec![3]);
        let sig = a.sign(shown.record.as_bytes());
        let st = x
            .approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
            .unwrap();
        assert_eq!(st, State::AwaitingSecond);
        // Nothing runs before stage 2.
        assert!(x.run_next().is_none());
        let second = x.show_second("pp-1").unwrap();
        let rec = second.stage2.as_bytes();
        let first = pezate_approval::record::parse_stage1(second.stage1.as_bytes()).unwrap();
        assert_eq!(first.second_stage.len(), 1);
        assert_eq!(first.second_stage[0].index, 3);
        // The stage-1 signature does not count as stage 2.
        assert!(x.approve_dangerous("pp-1", &shown.plan_hash, &sig).is_err());
        let r = x.approve_dangerous("pp-1", &shown.plan_hash, &second_key.sign(rec));
        if ok {
            assert_eq!(r.unwrap(), State::Approved);
            assert_eq!(run_done(&mut x).state, State::Done);
        } else {
            assert_eq!(r, Err(no("second_signer_must_differ")));
            assert_eq!(x.state("pp-1"), Some(State::AwaitingSecond));
        }
    }
}

#[test]
fn auditor_marks_add_but_never_remove() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // The auditor marks step 2 (nginx restart).
    submit_marked(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), restart_ssh()]),
        &[2],
    )
    .unwrap();
    let shown = x.show("pp-1").unwrap();
    assert_eq!(shown.marks.auditor_only, vec![2]);
    assert_eq!(shown.marks.second_stage(), vec![2, 3]);
    assert!(!shown.marks.auditor_heavy);
    // Marking more than half of the steps raises the warning.
    let m = Marks::new(
        &plan::parse(&procedure("pp-2", vec![restart_nginx()])).unwrap(),
        &[0, 1],
        None,
    );
    assert!(m.auditor_heavy);
}

#[test]
fn approval_ids_are_used_once() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    x.approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
        .unwrap();
    // Force the same id for the next show and try to replay.
    x.host.ids -= 1;
    with_packages(&mut x, &["zlib1g"]);
    submit(&mut x, &procedure_for("pp-2", "zlib1g", vec![])).unwrap();
    let shown2 = x.show("pp-2").unwrap();
    let sig2 = k.sign(shown2.record.as_bytes());
    assert_eq!(
        x.approve("pp-2", &shown2.plan_hash, shown2.txn_hash.as_deref(), &sig2),
        Err(no("approval_reused"))
    );
}

#[test]
fn pause_and_pending_limit() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.pause().unwrap();
    assert!(x.run_next().is_none());
    x.resume().unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);

    x.cfg.max_pending = 2;
    with_packages(&mut x, &["zlib1g", "libssl3", "postgresql-16"]);
    for (id, pkg) in [("pp-a", "zlib1g"), ("pp-b", "libssl3")] {
        submit(&mut x, &procedure_for(id, pkg, vec![])).unwrap();
    }
    // Full: the new one is refused and nothing waiting disappears.
    assert_eq!(
        submit(&mut x, &procedure_for("pp-c", "postgresql-16", vec![])),
        Err(no("too_many_pending"))
    );
    assert_eq!(x.state("pp-a"), Some(State::Pending));
    x.reject("pp-b").unwrap();
    assert_eq!(x.state("pp-b"), Some(State::Rejected));
    assert!(x.reject("pp-1").is_err());
}

#[test]
fn restart_rolls_back_what_was_running() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    // Simulate a crash: the state saved just before step 2 (after the
    // snapshot) is what survives.
    // Persists during run: running, step 0, step 1, step 2, ...
    x.host.crash_after_persists = Some(3);
    let log_before = x.host.log.clone();
    let out = x.run_next().unwrap();
    // The executor saw persist fail before step 2. Without `rolling_back`
    // saved, no rollback starts (nothing would record it): a person is
    // needed, and the executor pauses.
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some(ROLLBACK_NOT_RECORDED))
    );
    assert!(x.paused());
    assert!(
        !x.host.log[log_before.len()..]
            .iter()
            .any(|l| l.starts_with("rollback")),
        "{:?}",
        x.host.log
    );
    let saved = x.host.saved.clone();
    let cfg = x.cfg.clone();
    // A restart while nothing can be written: no rollback, the stored
    // state stays.
    let mut broken = Fake::new();
    broken.log.clear();
    broken.saved.clone_from(&saved);
    broken.crash_after_persists = Some(0);
    // (The fake panics if a rollback starts without `rolling_back` saved.)
    let Err(r) = Executor::restore(cfg.clone(), broken, &saved) else {
        panic!("restored without saving");
    };
    assert_eq!(r, no("persist_failed"));
    // Restart from the last durable state once it can be written: it says
    // running, with a snapshot, and is rolled back exactly once.
    let mut fresh = Fake::new();
    fresh.log.clear();
    let y = Executor::restore(cfg, fresh, &saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    // Not before the package manager is free.
    assert_eq!(y.host.log, ["waited free", "rollback snap-1"]);
    assert_eq!(y.host.waits[0].after, "interrupted");

    // Approved but not started survives a restart unchanged, and the
    // approval id stays used.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-2", vec![])).unwrap();
    approve1(&mut x, "pp-2", &k).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.state("pp-2"), Some(State::Approved));
    assert_eq!(run_done(&mut y).state, State::Done);
    assert!(Executor::restore(x.cfg.clone(), Fake::new(), b"{}").is_err());
}

#[test]
fn not_durable_means_not_started() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.crash_after_persists = Some(0);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("persist_failed"))
    );
    assert!(x.host.log.is_empty());
}

#[test]
fn the_auditor_must_answer_first() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let bytes = procedure("pp-1", vec![restart_nginx()]);
    x.submit(&bytes).unwrap();
    assert_eq!(x.show("pp-1").unwrap_err(), no("audit_missing"));
    let h = plan::hash_bytes(&bytes);
    let other = format!("sha256:{}", "f".repeat(64));
    assert_eq!(
        x.audit_result("pp-1", &other, &reviewed(&[])),
        Err(no("plan_hash_mismatch"))
    );
    assert_eq!(
        x.audit_result("pp-1", &h, &reviewed(&[99])),
        Err(no("bad_step_index"))
    );
    x.audit_result("pp-1", &h, &reviewed(&[])).unwrap();
    // Once only: a second answer (say, with marks removed) is refused.
    assert_eq!(
        x.audit_result("pp-1", &h, &reviewed(&[])),
        Err(no("audit_already_received"))
    );
    assert!(x.show("pp-1").is_ok());
}

#[test]
fn file_targets_must_be_restorable_and_not_programs() {
    let k = Key::new(1);
    let conf = || {
        Step::File(FileStep {
            path: "/srv/app/start.sh".into(),
            before_sha256: None,
            content: "x".into(),
        })
    };
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.executables = vec!["/srv/app/start.sh".into()];
    assert_eq!(
        submit(&mut x, &procedure("pp-1", vec![conf()])),
        Err(no("executable_target"))
    );
    // Outside the snapshot: a hand-off (stage 2), never applied.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![conf()])),
        ["outside_snapshot"]
    );
    assert_eq!(x.hand_offs[0].outside_scope, ["/srv/app/start.sh"]);
    // An executable outside the snapshot is still refused: the fences
    // come first.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.outside = vec!["/srv/".into()];
    x.host.executables = vec!["/srv/app/start.sh".into()];
    assert_eq!(
        submit(&mut x, &procedure("pp-1", vec![conf()])),
        Err(no("executable_target"))
    );
    // Became a program after approval: checked again before running.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![conf()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.executables = vec!["/srv/app/start.sh".into()];
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("executable_target"))
    );
    assert!(x.host.log.is_empty());
}

#[test]
fn removing_a_key_stops_what_it_approved() {
    let k = Key::new(1);
    let other = Key::new(2);
    let mut x = exec(SecondSigner::Same, &[&k, &other]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.cfg.signers = vec![other.signer("k1.pub")];
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("unknown_signer"))
    );
    assert!(x.host.log.is_empty());
}

#[test]
fn the_resolution_is_marked_and_removals_refused() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.extra = Some(Change {
        name: "libnew1".into(),
        arch: "amd64".into(),
        from: None,
        to: Some("1.0-1".into()),
        origin: None,
        files: None,
    });
    // A new package pulled in is a hand-off at V1 on a host where a
    // rollback switches the default subvolume, the Fake's host.
    assert_eq!(
        handed_off(&mut x, &procedure("pp-1", vec![])),
        [boot::NEW_PACKAGE_ON_BOOT_ELIGIBLE_HOST]
    );
    // The mark itself, for a host gate 1 does not cover.
    let proc = plan::parse(&procedure("pp-1", vec![])).unwrap();
    let res = x.resolve(&proc).unwrap();
    let marks = Marks::new(&proc, &[], res.as_ref());
    assert!(marks.machine.contains(&marks::Mark {
        step: 1,
        reason: marks::Reason::NewPackage
    }));
    assert_eq!(marks.second_stage(), vec![1]);

    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.extra = Some(Change {
        name: "libold1".into(),
        arch: "amd64".into(),
        from: Some("1".into()),
        to: None,
        origin: None,
        files: None,
    });
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(x.show("pp-1").unwrap_err(), no("removal_in_transaction"));
}

#[test]
fn more_unit_marks() {
    let p = |a, n: &str| {
        plan::parse(&procedure(
            "pp-1",
            vec![Step::Unit(UnitStep {
                action: a,
                name: n.into(),
            })],
        ))
        .unwrap()
    };
    use marks::{machine_marks, Reason::*};
    let reasons = |a, n| -> Vec<marks::Reason> {
        machine_marks(&p(a, n), None)
            .iter()
            .map(|m| m.reason)
            .collect()
    };
    assert_eq!(
        reasons(UnitAction::Restart, "ssh.service"),
        vec![RemoteAccess]
    );
    assert_eq!(
        reasons(UnitAction::Stop, "sshd@x.service"),
        vec![RemoteAccess]
    );
    assert_eq!(
        reasons(UnitAction::Stop, "NetworkManager.service"),
        vec![Network]
    );
    assert_eq!(reasons(UnitAction::Stop, "auditd.service"), vec![AuditOff]);
    // Enable and disable are refused by validation (not Level-A in v1); the
    // marks for them stay as a second line should they ever reach here.
    assert_eq!(
        reasons(UnitAction::Disable, "auditd.service"),
        vec![AuditOff]
    );
    assert!(reasons(UnitAction::Restart, "nginx.service").is_empty());
}

#[test]
fn allow_lists() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.file_allow = vec![];
    let file = Step::File(FileStep {
        path: "/etc/nginx/nginx.conf".into(),
        before_sha256: None,
        content: "x".into(),
    });
    assert_eq!(
        submit(&mut x, &procedure("pp-1", vec![file.clone()])),
        Err(no("path_not_allowed"))
    );
    // Whole components: /etc/nginx does not allow /etc/nginxx.
    x.cfg.file_allow = vec!["/etc/nginx/".into()];
    let near = Step::File(FileStep {
        path: "/etc/nginxx/a".into(),
        before_sha256: None,
        content: "x".into(),
    });
    assert_eq!(
        submit(&mut x, &procedure("pp-1", vec![near])),
        Err(no("path_not_allowed"))
    );
    assert!(submit(&mut x, &procedure("pp-1", vec![file])).is_ok());
    // A refused place stays refused even if allowed.
    x.cfg.file_allow = vec!["/etc".into()];
    let sudo = Step::File(FileStep {
        path: "/etc/sudoers.d/x".into(),
        before_sha256: None,
        content: "x".into(),
    });
    assert_eq!(
        submit(&mut x, &procedure("pp-2", vec![sudo])),
        Err(no("refused_path"))
    );
    // Units: exact names only, and narrowing after approval stops the run.
    let other = Step::Unit(UnitStep {
        action: UnitAction::Restart,
        name: "postgresql.service".into(),
    });
    assert_eq!(
        submit(&mut x, &procedure("pp-3", vec![other])),
        Err(no("unit_not_allowed"))
    );
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-4", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-4", &k).unwrap();
    x.cfg.unit_allow.clear();
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("unit_not_allowed"))
    );
}

#[test]
fn config_test_names_only_a_configured_profile() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let cfg_test = |p: Option<&str>| {
        Step::Check(CheckStep {
            kind: plan::CheckKind::ConfigTest,
            name: None,
            port: None,
            url: None,
            expect: None,
            profile: p.map(str::to_string),
        })
    };
    assert_eq!(
        submit(&mut x, &procedure("pp-1", vec![cfg_test(Some("apache"))])),
        Err(no("healthcheck_profile_not_allowed"))
    );
    // Missing profile: the shape check refuses it first.
    assert!(submit(&mut x, &procedure("pp-2", vec![cfg_test(None)])).is_err());
    submit(&mut x, &procedure("pp-3", vec![cfg_test(Some("nginx"))])).unwrap();
    approve1(&mut x, "pp-3", &k).unwrap();
    // Removed from the configuration after approval: the run stops.
    x.cfg.healthcheck_allow.clear();
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("healthcheck_profile_not_allowed"))
    );
}

#[test]
fn package_state_is_read_once_per_check() {
    let k = Key::new(1);
    // V2 refusing at its last package comparison (holds): one read, used
    // for the inventory, the installed versions and the holds.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(
        x.host.package_reads.get(),
        0,
        "submit and approve do not read"
    );
    x.host.held = vec!["openssl".into()];
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some("held_package_in_transaction"));
    assert_eq!(x.host.package_reads.get(), 1);
    // A full run: one read for V2, and one just before and one just after
    // the apply.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done);
    assert_eq!(x.host.package_reads.get(), 3);
}

#[test]
fn ambiguous_architecture_refuses() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.ambiguous = vec!["openssl".into()];
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("ambiguous_arch"))
    );
    assert!(x.host.log.is_empty(), "nothing ran");
}

fn saved_plan(x: &Executor<Fake>, id: &str) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["proc"]["plan_id"] == id)
        .cloned()
        .unwrap()
}

#[test]
fn approval_time_is_recorded_once_from_the_host_clock() {
    let k = Key::new(1);
    // One stage: set when stage 1 approves.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(
        saved_plan(&x, "pp-1")["approved_at"],
        serde_json::Value::Null
    );
    x.host.now = "2026-11-21T05:06:07Z".into();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(
        saved_plan(&x, "pp-1")["approved_at"],
        "2026-11-21T05:06:07Z"
    );
    // Later changes keep it.
    x.host.now = "2026-11-21T06:00:00Z".into();
    x.pause().unwrap();
    x.resume().unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
    assert_eq!(
        saved_plan(&x, "pp-1")["approved_at"],
        "2026-11-21T05:06:07Z"
    );
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(
        saved_plan(&y, "pp-1")["approved_at"],
        "2026-11-21T05:06:07Z"
    );

    // Two stages: not set by stage 1, set by stage 2.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-2", vec![restart_ssh()])).unwrap();
    x.host.now = "2026-11-21T05:00:00Z".into();
    assert_eq!(approve1(&mut x, "pp-2", &k).unwrap(), State::AwaitingSecond);
    assert_eq!(
        saved_plan(&x, "pp-2")["approved_at"],
        serde_json::Value::Null
    );
    let second = x.show_second("pp-2").unwrap();
    x.host.now = "2026-11-21T05:30:00Z".into();
    let sig = k.sign(second.stage2.as_bytes());
    assert_eq!(
        x.approve_dangerous("pp-2", &second.plan_hash, &sig)
            .unwrap(),
        State::Approved
    );
    assert_eq!(
        saved_plan(&x, "pp-2")["approved_at"],
        "2026-11-21T05:30:00Z"
    );
    x.host.now = "2026-11-21T07:00:00Z".into();
    x.reject("pp-2").unwrap();
    assert_eq!(
        saved_plan(&x, "pp-2")["approved_at"],
        "2026-11-21T05:30:00Z"
    );
}

#[test]
fn old_state_without_approval_time_loads() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    for p in v["plans"].as_array_mut().unwrap() {
        assert!(p.as_object_mut().unwrap().remove("approved_at").is_some());
    }
    let old = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &old).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::Approved));
    assert_eq!(
        saved_plan(&y, "pp-1")["approved_at"],
        serde_json::Value::Null
    );
    assert_eq!(run_done(&mut y).state, State::Done);
}

#[test]
fn expiry_is_saved() {
    let k = Key::new(1);
    let late = "2026-11-22T03:00:00Z";
    let expired = serde_json::to_value(State::Expired).unwrap();
    let mut x = exec(SecondSigner::Same, &[&k]);

    // Found by show.
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    x.host.now = late.into();
    x.host.saved.clear();
    assert_eq!(x.show("pp-1").err(), Some(no("expired")));
    assert_eq!(saved_plan(&x, "pp-1")["state"], expired);

    // Found by approve, after a show in time.
    x.host.now = "2026-11-21T04:00:00Z".into();
    submit(&mut x, &procedure("pp-2", vec![])).unwrap();
    let shown = x.show("pp-2").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    x.host.now = late.into();
    x.host.saved.clear();
    assert_eq!(
        x.approve("pp-2", &shown.plan_hash, shown.txn_hash.as_deref(), &sig),
        Err(no("expired"))
    );
    assert_eq!(saved_plan(&x, "pp-2")["state"], expired);

    // Found by the second stage.
    x.host.now = "2026-11-21T04:00:00Z".into();
    submit(&mut x, &procedure("pp-3", vec![restart_ssh()])).unwrap();
    approve1(&mut x, "pp-3", &k).unwrap();
    let second = x.show_second("pp-3").unwrap();
    x.host.now = late.into();
    x.host.saved.clear();
    assert_eq!(
        x.approve_dangerous("pp-3", &second.plan_hash, &k.sign(second.stage2.as_bytes())),
        Err(no("expired"))
    );
    assert_eq!(saved_plan(&x, "pp-3")["state"], expired);
    assert_eq!(
        saved_plan(&x, "pp-3")["approved_at"],
        serde_json::Value::Null
    );

    // A failed save is reported rather than hidden.
    x.host.now = "2026-11-21T04:00:00Z".into();
    submit(&mut x, &procedure("pp-4", vec![])).unwrap();
    x.host.now = late.into();
    x.host.crash_after_persists = Some(0);
    assert_eq!(x.show("pp-4").err(), Some(no("persist_failed")));
}

#[test]
fn manual_rollback_mode_starts_nothing() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.rollback_mode = RollbackMode::Manual;
    x.host.fail_on = Some("check");
    let check = Step::Check(CheckStep {
        kind: plan::CheckKind::UnitActive,
        name: Some("nginx.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    });
    submit(&mut x, &procedure("pp-1", vec![restart_nginx(), check])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some(ROLLBACK_MANUAL_REQUIRED))
    );
    assert!(
        !x.host.log.iter().any(|l| l.starts_with("rollback")),
        "{:?}",
        x.host.log
    );
    assert!(x.paused());
    let saved: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(saved["plans"][0]["state"], "needs_attention");
    assert_eq!(saved["plans"][0]["failure"], "fake_failure");

    // A restart that finds it running does not start a rollback either.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.cfg.rollback_mode = RollbackMode::Manual;
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.crash_after_persists = Some(3);
    let _ = x.run_next().unwrap();
    let saved = x.host.saved.clone();
    let mut fresh = Fake::new();
    fresh.log.clear();
    let y = Executor::restore(x.cfg.clone(), fresh, &saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
    assert!(y.host.log.is_empty(), "{:?}", y.host.log);

    // The default is auto.
    assert_eq!(RollbackMode::default(), RollbackMode::Auto);
}

#[test]
fn restart_never_starts_a_rollback_again() {
    let k = Key::new(1);
    for mode in [RollbackMode::Auto, RollbackMode::Manual] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.fail_on = Some("unit");
        x.host.rollback_result = Some(Rollback::NeedsReboot);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        x.run_next().unwrap();
        // The state as saved while the rollback was going on.
        let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
        v["plans"][0]["state"] = "rolling_back".into();
        v["plans"][0]["reason"] = serde_json::Value::Null;
        v["paused"] = false.into();
        let saved = serde_json::to_vec(&v).unwrap();
        let mut cfg = x.cfg.clone();
        cfg.rollback_mode = mode;
        let mut fresh = Fake::new();
        fresh.log.clear();
        let y = Executor::restore(cfg, fresh, &saved).unwrap();
        assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
        assert!(y.host.log.is_empty(), "no rollback: {:?}", y.host.log);
        assert!(y.paused());
        let v: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
        assert_eq!(v["plans"][0]["reason"], ROLLBACK_INTERRUPTED);
        assert_eq!(v["plans"][0]["failure"], "fake_failure");
    }
}

const STATE_DIR: &str = "/var/lib/pezate-exec";
const LOG_DIR: &str = "/var/log/pezate-exec";

fn position(default: Option<&str>, booted: Option<&str>) -> Option<SnapshotPosition> {
    Some(SnapshotPosition {
        default: default.map(str::to_string),
        booted: booted.map(str::to_string),
    })
}

#[test]
fn state_inside_the_snapshot_refuses_new_runs() {
    let k = Key::new(1);
    for (inside, unmeasured, missing, code) in [
        (vec![STATE_DIR], vec![], vec![], STATE_INSIDE_SNAPSHOT),
        (vec![LOG_DIR], vec![], vec![], STATE_INSIDE_SNAPSHOT),
        // Inside wins over unknown: the more precise reason.
        (
            vec![LOG_DIR],
            vec![STATE_DIR],
            vec![],
            STATE_INSIDE_SNAPSHOT,
        ),
        (vec![], vec![STATE_DIR], vec![], STATE_LOCATION_UNKNOWN),
        (vec![], vec![], vec![LOG_DIR], STATE_LOCATION_UNKNOWN),
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        let own = |l: Vec<&str>| l.into_iter().map(str::to_string).collect();
        x.host.inside = own(inside);
        x.host.unmeasured = own(unmeasured);
        x.host.missing = own(missing);
        let r = x.check_placement(STATE_DIR, LOG_DIR);
        assert_eq!(r.blocked, Some(code));
        assert_eq!(x.blocked(), Some(code));
        assert_eq!(x.placement_warnings(), [code]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        // Shown (read only), but not approved: the plan stays pending.
        let shown = x.show("pp-1").unwrap();
        let sig = k.sign(shown.record.as_bytes());
        let err = x
            .approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
            .unwrap_err();
        assert_eq!(err.code, code);
        assert_eq!(x.state("pp-1"), Some(State::Pending));
        assert!(x.run_next().is_none());
        assert!(x.host.log.is_empty(), "{:?}", x.host.log);
    }
}

#[test]
fn an_approved_plan_waits_while_blocked() {
    // Approved before the restart that found the state inside the root.
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let mut fresh = Fake::new();
    fresh.inside = vec![STATE_DIR.into()];
    let mut y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
    y.check_placement(STATE_DIR, LOG_DIR);
    assert!(y.run_next().is_none());
    assert_eq!(y.state("pp-1"), Some(State::Approved));
    assert!(y.host.log.is_empty());
}

#[test]
fn state_outside_the_snapshot_runs_and_lists_what_is_outside() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // Unmeasured or missing candidates are left out, not guessed; another
    // device that keeps its data apart (NFS on /srv) is outside.
    x.host.inside = vec!["/var".into(), "/var/lib".into(), "/root".into()];
    x.host.unmeasured = vec!["/tmp".into(), "/opt".into()];
    x.host.own_storage = vec!["/srv".into()];
    x.host.missing = vec!["/usr/local".into()];
    let r = x.check_placement(STATE_DIR, LOG_DIR);
    assert_eq!((r.state, r.log), (Placement::Separate, Placement::Separate));
    assert_eq!(r.blocked, None);
    assert!(x.placement_warnings().is_empty());
    let want: Vec<String> = [
        "/home",
        "/srv",
        "/var/cache",
        LOG_DIR,
        STATE_DIR,
        "/var/log",
        JOURNAL_DIR,
        "/var/spool",
        "/var/tmp",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let mut sorted = want.clone();
    sorted.sort();
    assert_eq!(r.outside.as_deref(), Some(&sorted[..]));
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let shown = x.show("pp-1").unwrap();
    assert_eq!(shown.outside_snapshot.as_deref(), Some(&sorted[..]));
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
    // Not measured (the state directory unknown): no list at all.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.unmeasured = vec![STATE_DIR.into()];
    assert_eq!(x.check_placement(STATE_DIR, LOG_DIR).outside, None);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    assert_eq!(x.show("pp-1").unwrap().outside_snapshot, None);
    // Never measured: no list either, and the key is left out.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let shown = x.show("pp-1").unwrap();
    assert_eq!(shown.outside_snapshot, None);
    assert!(serde_json::to_value(&shown)
        .unwrap()
        .get("outside_snapshot")
        .is_none());
}

#[test]
fn state_on_an_unknown_file_system_still_blocks() {
    // Listed as outside when a candidate, but the state and audit log
    // directories must be known to be apart: overlayfs may keep its data
    // in the root subvolume.
    let k = Key::new(1);
    for own in [false, true] {
        for dir in [STATE_DIR, LOG_DIR] {
            let mut x = exec(SecondSigner::Same, &[&k]);
            let l = vec![dir.into(), "/srv".into()];
            if own {
                x.host.own_storage = l;
            } else {
                x.host.other_fs = l;
            }
            let r = x.check_placement(STATE_DIR, LOG_DIR);
            assert_eq!(r.blocked, Some(STATE_LOCATION_UNKNOWN), "{dir} {own}");
            assert_eq!(r.outside, None);
            assert!(r.outside_unchecked.is_empty());
        }
    }
}

#[test]
fn own_storage_is_outside_and_a_maybe_stacked_file_system_is_unchecked() {
    // NFS (or tmpfs, ZFS, ...) on /srv cannot be in the root subvolume:
    // outside. Overlayfs, FUSE or an unknown type on /opt may be: never
    // called outside, listed as not checked; the hidden /home apart.
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.own_storage = vec!["/srv".into()];
    x.host.other_fs = vec!["/opt".into(), "/var/spool".into()];
    x.host.hidden = vec!["/home".into()];
    let r = x.check_placement(STATE_DIR, LOG_DIR);
    assert_eq!(r.blocked, None);
    let outside = r.outside.clone().unwrap();
    assert!(outside.contains(&"/srv".to_string()));
    for p in ["/opt", "/var/spool", "/home"] {
        assert!(!outside.contains(&p.to_string()), "{p}");
    }
    assert_eq!(r.outside_unchecked, ["/opt", "/var/spool"]);
    assert_eq!(r.outside_sandbox_hidden, ["/home"]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let shown = x.show("pp-1").unwrap();
    assert_eq!(shown.outside_unchecked, ["/opt", "/var/spool"]);
    assert_eq!(shown.outside_sandbox_hidden, ["/home"]);
    assert_eq!(shown.outside_snapshot, Some(outside));
    // The codes are stable: they reach the audit log as details.
    assert_eq!(FS_OWN_STORAGE, "fs_own_storage");
    assert_eq!(FS_TYPE_UNKNOWN, "fs_type_unknown");
}

#[test]
fn places_the_sandbox_hides_are_listed_apart_as_likely_outside() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    // ProtectHome= covers /home and /root; another unknown stays dropped,
    // and a place on an unknown file system stays not checked.
    x.host.hidden = vec!["/root".into(), "/home".into()];
    x.host.unmeasured = vec!["/srv".into()];
    x.host.other_fs = vec!["/opt".into()];
    let r = x.check_placement(STATE_DIR, LOG_DIR);
    assert_eq!(r.blocked, None);
    assert_eq!(r.outside_sandbox_hidden, ["/home", "/root"]);
    assert_eq!(r.outside_unchecked, ["/opt"]);
    let outside = r.outside.clone().unwrap();
    for p in ["/home", "/root", "/srv", "/opt"] {
        assert!(!outside.contains(&p.to_string()), "{p}");
    }
    assert!(outside.contains(&"/var/log".to_string()));
    assert!(x.placement_warnings().is_empty());
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let shown = x.show("pp-1").unwrap();
    assert_eq!(shown.outside_sandbox_hidden, ["/home", "/root"]);
    assert_eq!(shown.outside_unchecked, ["/opt"]);
    assert_eq!(shown.outside_snapshot, Some(outside));
    let v = serde_json::to_value(&shown).unwrap();
    assert_eq!(
        v["outside_sandbox_hidden"],
        serde_json::json!(["/home", "/root"])
    );
    assert_eq!(v["outside_unchecked"], serde_json::json!(["/opt"]));
    // The answer round-trips, and one without the keys still parses.
    let back: Shown = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(back, shown);
    let mut old = v;
    old.as_object_mut().unwrap().remove("outside_unchecked");
    old.as_object_mut()
        .unwrap()
        .remove("outside_sandbox_hidden");
    let back: Shown = serde_json::from_value(old).unwrap();
    assert!(back.outside_unchecked.is_empty());
    assert!(back.outside_sandbox_hidden.is_empty());
    // Nothing hidden: the keys are left out.
    let mut x = exec(SecondSigner::Same, &[&k]);
    let r = x.check_placement(STATE_DIR, LOG_DIR);
    assert!(r.outside_unchecked.is_empty());
    assert!(r.outside_sandbox_hidden.is_empty());
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    let v = serde_json::to_value(x.show("pp-1").unwrap()).unwrap();
    assert!(v.get("outside_unchecked").is_none());
    assert!(v.get("outside_sandbox_hidden").is_none());
    // Not measured (the state directory unknown): no list, hidden or not.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.hidden = vec!["/home".into()];
    x.host.unmeasured = vec![STATE_DIR.into()];
    let r = x.check_placement(STATE_DIR, LOG_DIR);
    assert_eq!(r.outside, None);
    assert!(r.outside_unchecked.is_empty());
    assert!(r.outside_sandbox_hidden.is_empty());
}

#[test]
fn journal_inside_the_snapshot_is_only_a_warning() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.inside = vec![JOURNAL_DIR.into()];
    let r = x.check_placement(STATE_DIR, LOG_DIR);
    assert_eq!(r.journal, Placement::InsideRoot);
    assert_eq!(r.blocked, None);
    assert_eq!(
        x.placement_warnings(),
        [pezate_ipc::warning::JOURNAL_INSIDE_SNAPSHOT]
    );
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
}

/// Run a procedure whose unit step fails and whose rollback needs a
/// reboot, with `pos` as the position right after the switch.
fn awaiting_reboot(k: &Key, pos: Option<SnapshotPosition>) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    x.host.reported_target = pos.as_ref().and_then(|p| p.default.clone());
    x.host.position = pos;
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
    x
}

#[test]
fn the_rollback_target_and_boot_are_recorded() {
    let k = Key::new(1);
    let x = awaiting_reboot(&k, position(Some("43"), Some("41")));
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["rollback_target"], "43");
    assert_eq!(p["rollback_boot"], "boot-1");
}

#[test]
fn an_unconfirmed_rollback_target_needs_attention_at_once() {
    let k = Key::new(1);
    // The reported default missing, different from the backend's, or the
    // backend unreadable.
    for (reported, pos) in [
        (None, position(Some("43"), Some("41"))),
        (Some("44"), position(Some("43"), Some("41"))),
        (Some("43"), position(None, Some("41"))),
        (Some("43"), None),
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.fail_on = Some("unit");
        x.host.rollback_result = Some(Rollback::NeedsReboot);
        x.host.reported_target = reported.map(str::to_string);
        x.host.position = pos.clone();
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::NeedsAttention, Some(ROLLBACK_TARGET_UNKNOWN)),
            "{reported:?} {pos:?}"
        );
        assert!(x.paused());
        let p = saved_plan(&x, "pp-1");
        assert_eq!(p["failure"], "fake_failure");
        assert!(p.get("rollback_target").is_none());
        // One rollback only, and not again after a restart.
        let n = x
            .host
            .log
            .iter()
            .filter(|l| l.starts_with("rollback"))
            .count();
        assert_eq!(n, 1);
        let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
        assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
        assert!(y.host.log.is_empty());
    }
}

#[test]
fn after_the_reboot_the_target_is_checked() {
    let k = Key::new(1);
    type Case = (
        Option<SnapshotPosition>,
        &'static str,
        Option<SnapshotPosition>,
        State,
        Option<&'static str>,
    );
    let at = |d, b| position(d, b);
    let cases: Vec<Case> = vec![
        // Same boot: still waiting, nothing read.
        (
            at(Some("43"), Some("41")),
            "boot-1",
            at(Some("43"), Some("41")),
            State::AwaitingReboot,
            Some("fake_failure"),
        ),
        // Booted on the target.
        (
            at(Some("43"), Some("41")),
            "boot-2",
            at(Some("43"), Some("43")),
            State::RolledBack,
            Some("fake_failure"),
        ),
        // Only one of the two known, and it is the target.
        (
            at(Some("43"), None),
            "boot-2",
            at(None, Some("43")),
            State::RolledBack,
            Some("fake_failure"),
        ),
        // The default alone is not enough (a boot pin may override it), but `/` is measured
        // as the target's subvolume.
        (
            at(Some("43"), None),
            "boot-2",
            at(Some("43"), None),
            State::RolledBack,
            Some("fake_failure"),
        ),
        // The default changed since (rolled forward by hand, or another
        // rollback).
        (
            at(Some("43"), Some("41")),
            "boot-2",
            at(Some("44"), Some("43")),
            State::NeedsAttention,
            Some(ROLLBACK_DEFAULT_MISMATCH),
        ),
        // Booted something else (a boot menu entry, or the old root).
        (
            at(Some("43"), Some("41")),
            "boot-2",
            at(Some("43"), Some("41")),
            State::NeedsAttention,
            Some(ROLLBACK_NOT_BOOTED),
        ),
        // snapper names nothing (form A): `/` decides.
        (
            at(Some("43"), Some("41")),
            "boot-2",
            at(None, None),
            State::RolledBack,
            Some("fake_failure"),
        ),
        (
            at(Some("43"), Some("41")),
            "boot-2",
            None,
            State::NeedsAttention,
            Some("position_unreadable"),
        ),
        // The boot id cannot be read: still waiting.
        (
            at(Some("43"), Some("41")),
            "",
            at(Some("43"), Some("43")),
            State::AwaitingReboot,
            Some("fake_failure"),
        ),
    ];
    for (i, (before, boot, after, state, reason)) in cases.into_iter().enumerate() {
        let x = awaiting_reboot(&k, before);
        let mut fresh = Fake::new();
        fresh.boot = boot.into();
        fresh.position = after;
        fresh.root = Some(ON_TARGET);
        let y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
        assert_eq!(y.state("pp-1"), Some(state), "case {i}");
        let p = saved_plan(&y, "pp-1");
        assert_eq!(p["reason"].as_str(), reason, "case {i}");
        assert_eq!(p["failure"], "fake_failure", "case {i}");
        // Still paused in every case: a person resumes.
        assert!(y.paused(), "case {i}");
        // Never a second rollback.
        assert!(
            !y.host.log.iter().any(|l| l.starts_with("rollback")),
            "case {i}"
        );
    }
}

/// Form A: `/` is the top-level subvolume before the rollback. After the
/// reboot onto the copy, the restored root's `.snapshots` is empty and
/// snapper names no snapshot; the subvolume ID of `/` decides.
#[test]
fn form_a_lands_on_the_recorded_subvolume() {
    let k = Key::new(1);
    let before = |reported_id: Option<u64>| {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.root = Some((FS_TREE_ID, "/"));
        x.host.fail_on = Some("unit");
        x.host.rollback_result = Some(Rollback::NeedsReboot);
        x.host.reported_target = Some("43".into());
        x.host.reported_target_id = reported_id;
        x.host.position = position(Some("43"), Some("41"));
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
        x
    };
    let x = before(Some(TARGET_ID));
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["rollback_target"], "43");
    assert_eq!(p["rollback_target_id"], TARGET_ID);
    assert_eq!(p["default_subvol_id"], FS_TREE_ID);
    let on_target = (TARGET_ID, "/.snapshots/43/snapshot");
    type Case = (
        Option<(u64, &'static str)>,
        Option<&'static str>,
        Option<SnapshotPosition>,
        State,
        Option<&'static str>,
    );
    let cases: Vec<Case> = vec![
        // snapper empty, `/` the recorded subvolume.
        (
            Some(on_target),
            None,
            position(None, None),
            State::RolledBack,
            Some("fake_failure"),
        ),
        // snapper answering too, and agreeing.
        (
            Some(on_target),
            None,
            position(Some("43"), Some("43")),
            State::RolledBack,
            Some("fake_failure"),
        ),
        // Another subvolume as `/` (the old top level, or another one).
        (
            Some((FS_TREE_ID, "/")),
            None,
            position(None, None),
            State::NeedsAttention,
            Some(ROLLBACK_NOT_BOOTED),
        ),
        (
            Some((302, "/.snapshots/44/snapshot")),
            None,
            position(None, None),
            State::NeedsAttention,
            Some(ROLLBACK_NOT_BOOTED),
        ),
        // snapper naming another snapshot, though `/` matches.
        (
            Some(on_target),
            None,
            position(None, Some("44")),
            State::NeedsAttention,
            Some(ROLLBACK_NOT_BOOTED),
        ),
        (
            Some(on_target),
            None,
            position(Some("44"), None),
            State::NeedsAttention,
            Some(ROLLBACK_DEFAULT_MISMATCH),
        ),
        // mountinfo unreadable, or no `subvolid=` on the line of `/`.
        (
            None,
            Some(ROOT_MOUNT_UNCLEAR),
            position(None, None),
            State::NeedsAttention,
            Some(ROLLBACK_UNVERIFIED),
        ),
        (
            None,
            Some(ROOT_MOUNT_UNCLEAR),
            position(Some("43"), Some("43")),
            State::NeedsAttention,
            Some(ROLLBACK_UNVERIFIED),
        ),
    ];
    for (i, (root, unclear, after, state, reason)) in cases.into_iter().enumerate() {
        let mut fresh = Fake::new();
        fresh.boot = "boot-2".into();
        fresh.root = root;
        fresh.root_unclear = unclear;
        fresh.position = after;
        let y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
        assert_eq!(y.state("pp-1"), Some(state), "case {i}");
        let p = saved_plan(&y, "pp-1");
        assert_eq!(p["reason"].as_str(), reason, "case {i}");
        assert!(y.paused(), "case {i}");
        assert!(
            !y.host.log.iter().any(|l| l.starts_with("rollback")),
            "case {i}"
        );
    }

    // No ID recorded: reported none, or a state saved before the field
    // existed. Never rolled back, whatever is measured.
    let none = before(None);
    assert!(saved_plan(&none, "pp-1")
        .get("rollback_target_id")
        .is_none());
    let mut old: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    for p in old["plans"].as_array_mut().unwrap() {
        p.as_object_mut().unwrap().remove("rollback_target_id");
    }
    let old = serde_json::to_vec(&old).unwrap();
    for saved in [&none.host.saved, &old] {
        for pos in [position(None, None), position(Some("43"), Some("43"))] {
            let mut fresh = Fake::new();
            fresh.boot = "boot-2".into();
            fresh.root = Some(on_target);
            fresh.position = pos;
            let y = Executor::restore(x.cfg.clone(), fresh, saved).unwrap();
            assert_eq!(y.state("pp-1"), Some(State::NeedsAttention));
            let p = saved_plan(&y, "pp-1");
            assert_eq!(p["reason"], ROLLBACK_UNVERIFIED);
        }
    }
}

#[test]
fn landing_rules() {
    let p = |d: Option<&str>, b: Option<&str>| SnapshotPosition {
        default: d.map(str::to_string),
        booted: b.map(str::to_string),
    };
    let rec = Recorded {
        snapshot: Some("6"),
        root_before: Some(256),
        target: Some("7"),
        target_id: Some(301),
    };
    let on = Some(301);
    // snapper naming the target, and `/` the target's subvolume.
    assert_eq!(check_landing(&rec, on, &p(Some("7"), Some("7"))), Ok(()));
    assert_eq!(check_landing(&rec, on, &p(None, Some("7"))), Ok(()));
    // The default alone is not enough (a boot pin may override it), but the subvolume
    // measured as `/` is.
    assert_eq!(check_landing(&rec, on, &p(Some("7"), None)), Ok(()));
    // Form A: snapper names nothing (the restored root's `.snapshots`
    // is empty); the subvolume ID decides.
    assert_eq!(check_landing(&rec, on, &p(None, None)), Ok(()));
    // Another subvolume as `/`, whatever snapper says.
    for pos in [p(None, None), p(Some("7"), Some("7")), p(Some("7"), None)] {
        assert_eq!(
            check_landing(&rec, Some(302), &pos),
            Err(ROLLBACK_NOT_BOOTED),
            "{pos:?}"
        );
        assert_eq!(
            check_landing(&rec, Some(256), &pos),
            Err(ROLLBACK_NOT_BOOTED),
            "{pos:?}"
        );
        // `/` unknown (mountinfo unreadable, no `subvolid=`).
        assert_eq!(
            check_landing(&rec, None, &pos),
            Err(ROLLBACK_UNVERIFIED),
            "{pos:?}"
        );
    }
    // snapper naming another snapshot, even with the ID matching.
    assert_eq!(
        check_landing(&rec, on, &p(None, Some("6"))),
        Err(ROLLBACK_NOT_BOOTED)
    );
    assert_eq!(
        check_landing(&rec, on, &p(Some("8"), Some("7"))),
        Err(ROLLBACK_DEFAULT_MISMATCH)
    );
    assert_eq!(
        check_landing(&rec, on, &p(Some("7"), Some("6"))),
        Err(ROLLBACK_NOT_BOOTED)
    );
    assert_eq!(
        check_landing(&rec, on, &p(Some("8"), None)),
        Err(ROLLBACK_DEFAULT_MISMATCH)
    );
    // Nothing recorded.
    let none = Recorded {
        target: None,
        target_id: None,
        ..rec
    };
    assert_eq!(
        check_landing(&none, on, &p(Some("7"), Some("7"))),
        Err(ROLLBACK_TARGET_UNKNOWN)
    );
    // A record that does not hang together never passes.
    let bad = [
        Recorded {
            target_id: None,
            ..rec
        },
        // The top level, or not a subvolume ID at all.
        Recorded {
            target_id: Some(FS_TREE_ID),
            ..rec
        },
        Recorded {
            target_id: Some(255),
            ..rec
        },
        Recorded {
            target_id: Some(u64::MAX),
            ..rec
        },
        // The root before the rollback.
        Recorded {
            root_before: Some(301),
            ..rec
        },
        Recorded {
            root_before: None,
            ..rec
        },
        // No step-0 snapshot, or the target that snapshot itself.
        Recorded {
            snapshot: None,
            ..rec
        },
        Recorded {
            snapshot: Some("7"),
            ..rec
        },
    ];
    for r in bad {
        let root = r.target_id.or(on);
        for pos in [p(None, None), p(Some("7"), Some("7"))] {
            assert_eq!(
                check_landing(&r, root, &pos),
                Err(ROLLBACK_UNVERIFIED),
                "{r:?} {pos:?}"
            );
        }
    }
}

#[test]
fn placement_is_measured_again_at_approval_and_before_a_run() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.check_placement(STATE_DIR, LOG_DIR);
    assert_eq!(x.take_placement_change(), None, "the start is logged apart");
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    // The state directory is found inside the root when the approval
    // comes: refused, and the change is reported once.
    x.host.inside = vec![STATE_DIR.into()];
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    let err = x
        .approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
        .unwrap_err();
    assert_eq!(err.code, STATE_INSIDE_SNAPSHOT);
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    let r = x.take_placement_change().unwrap();
    assert_eq!(r.state, Placement::InsideRoot);
    assert_eq!(x.take_placement_change(), None);
    // Back outside: still refused until a restart, and the new result is
    // reported once.
    x.host.inside.clear();
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    let err = x
        .approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
        .unwrap_err();
    assert_eq!(err.code, STATE_INSIDE_SNAPSHOT);
    let r = x.take_placement_change().unwrap();
    assert_eq!(
        (r.state, r.blocked),
        (Placement::Separate, Some(STATE_INSIDE_SNAPSHOT))
    );
    // Unchanged: nothing reported.
    let shown = x.show("pp-1").unwrap();
    let sig = k.sign(shown.record.as_bytes());
    assert!(x
        .approve("pp-1", &shown.plan_hash, shown.txn_hash.as_deref(), &sig)
        .is_err());
    assert_eq!(x.take_placement_change(), None);

    // Approved while outside, then the log directory becomes unknown just
    // before the run: nothing runs, the plan stays approved.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.check_placement(STATE_DIR, LOG_DIR);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.unmeasured = vec![LOG_DIR.into()];
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    assert!(x.host.log.is_empty());
    assert_eq!(x.blocked(), Some(STATE_LOCATION_UNKNOWN));
    assert!(x.take_placement_change().is_some());
    // Nothing approved: run_next does not measure.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.check_placement(STATE_DIR, LOG_DIR);
    x.host.inside = vec![STATE_DIR.into()];
    assert!(x.run_next().is_none());
    assert_eq!(x.take_placement_change(), None);
}

#[test]
fn signer_keys_warning_needs_the_old_keys_back_after_others() {
    let k = Key::new(1);
    let w = pezate_ipc::warning::SIGNER_KEYS_MAY_HAVE_REVERTED;
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.set_signers_hash("sha256:a").unwrap();
    x.host.fail_on = Some("unit");
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::RolledBack);
    assert_eq!(saved_plan(&x, "pp-1")["signers_at_snapshot"], "sha256:a");
    // Rolled back, but the keys never changed: no warning.
    assert!(!x.warnings().contains(&w));
    let start = |saved: &[u8], hash: &str| {
        let mut y = Executor::restore(x.cfg.clone(), Fake::new(), saved).unwrap();
        y.set_signers_hash(hash).unwrap();
        y
    };
    // A start with other keys (one removed): marked, no warning yet.
    let y = start(&x.host.saved, "sha256:b");
    assert_eq!(saved_plan(&y, "pp-1")["signers_changed"], true);
    assert!(!y.warnings().contains(&w));
    // The old keys again (as a rollback brings them back): warning.
    let z = start(&y.host.saved, "sha256:a");
    assert_eq!(z.warnings(), [w]);
    // The key removed again: cleared.
    let z2 = start(&z.host.saved, "sha256:b");
    assert!(!z2.warnings().contains(&w));
    // Not for a plan that is not rolled back.
    let mut v = serde_json::from_slice::<serde_json::Value>(&z.host.saved).unwrap();
    v["plans"][0]["state"] = "done".into();
    let z3 = start(&serde_json::to_vec(&v).unwrap(), "sha256:a");
    assert!(!z3.warnings().contains(&w));
}

/// A rules check whose answer the test changes, and how often it ran.
fn rules_check(
    x: &mut Executor<Fake>,
    start: RulesReport,
) -> (
    std::rc::Rc<std::cell::Cell<RulesReport>>,
    std::rc::Rc<std::cell::Cell<u32>>,
) {
    let answer = std::rc::Rc::new(std::cell::Cell::new(start));
    let calls = std::rc::Rc::new(std::cell::Cell::new(0));
    let (a, c) = (answer.clone(), calls.clone());
    let r = x.set_rules_check(Box::new(move || {
        c.set(c.get() + 1);
        a.get()
    }));
    assert_eq!(r, start);
    (answer, calls)
}

const NOT_APPLIED: RulesReport = RulesReport {
    blocked: Some(POLKIT_RULES_NOT_APPLIED),
    detail: Some("not_found"),
};
const OUTDATED: RulesReport = RulesReport {
    blocked: Some(POLKIT_RULES_OUTDATED),
    detail: Some("mismatch"),
};

#[test]
fn polkit_rules_not_applied_refuses_approvals_until_fixed() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let (answer, _) = rules_check(&mut x, NOT_APPLIED);
    assert_eq!(x.take_rules_change(), None, "the start is logged apart");
    assert_eq!(x.warnings(), [POLKIT_RULES_NOT_APPLIED]);
    // Submit, show and reject still work.
    with_packages(&mut x, &["zlib1g"]);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    submit(
        &mut x,
        &procedure_for("pp-2", "zlib1g", vec![restart_nginx()]),
    )
    .unwrap();
    x.reject("pp-2").unwrap();
    assert_eq!(
        approve1(&mut x, "pp-1", &k).unwrap_err().code,
        POLKIT_RULES_NOT_APPLIED
    );
    assert_eq!(x.state("pp-1"), Some(State::Pending));
    // Unchanged: nothing to log.
    assert_eq!(x.take_rules_change(), None);
    // Now outdated: still refused, the change reported once.
    answer.set(OUTDATED);
    assert_eq!(
        approve1(&mut x, "pp-1", &k).unwrap_err().code,
        POLKIT_RULES_OUTDATED
    );
    assert_eq!(x.take_rules_change(), Some(OUTDATED));
    assert_eq!(x.take_rules_change(), None);
    assert_eq!(x.warnings(), [POLKIT_RULES_OUTDATED]);
    // Fixed without a restart: approved and run.
    answer.set(RulesReport::APPLIED);
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    assert_eq!(x.take_rules_change(), Some(RulesReport::APPLIED));
    assert!(x.warnings().is_empty());
    assert_eq!(run_done(&mut x).state, State::Done);
}

#[test]
fn polkit_rules_refuse_the_second_stage() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let (answer, _) = rules_check(&mut x, RulesReport::APPLIED);
    submit(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), restart_ssh()]),
    )
    .unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::AwaitingSecond);
    let second = x.show_second("pp-1").unwrap();
    let sig = k.sign(second.stage2.as_bytes());
    answer.set(OUTDATED);
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig)
            .unwrap_err()
            .code,
        POLKIT_RULES_OUTDATED
    );
    assert_eq!(x.state("pp-1"), Some(State::AwaitingSecond));
    answer.set(RulesReport::APPLIED);
    assert_eq!(
        x.approve_dangerous("pp-1", &second.plan_hash, &sig)
            .unwrap(),
        State::Approved
    );
}

#[test]
fn an_approved_plan_waits_while_the_polkit_rules_are_not_applied() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    let (answer, calls) = rules_check(&mut x, RulesReport::APPLIED);
    // Nothing approved: run_next does not check.
    assert!(x.run_next().is_none());
    assert_eq!(calls.get(), 1);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(calls.get(), 2, "checked at the approval");
    // The record is removed before the run: nothing runs, still approved.
    answer.set(NOT_APPLIED);
    assert!(x.run_next().is_none());
    assert_eq!(calls.get(), 3, "checked just before the run");
    assert_eq!(x.state("pp-1"), Some(State::Approved));
    assert!(x.host.log.is_empty());
    assert_eq!(x.take_rules_change(), Some(NOT_APPLIED));
    // Again: not reported again.
    assert!(x.run_next().is_none());
    assert_eq!(x.take_rules_change(), None);
    // Applied: it runs.
    answer.set(RulesReport::APPLIED);
    assert_eq!(run_done(&mut x).state, State::Done);
    assert_eq!(x.take_rules_change(), Some(RulesReport::APPLIED));
}

#[test]
fn without_a_rules_check_nothing_is_blocked() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    assert_eq!(x.recheck_rules(), None);
    assert_eq!(x.rules_blocked(), None);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
}

// ------------------------------------------------------ second health check

fn unit_active() -> Step {
    Step::Check(CheckStep {
        kind: plan::CheckKind::UnitActive,
        name: Some("nginx.service".into()),
        port: None,
        url: None,
        expect: None,
        profile: None,
    })
}

/// pp-1 (restart nginx, check it) run through its first check.
fn verifying(k: &Key) -> Executor<Fake> {
    let mut x = exec(SecondSigner::Same, &[k]);
    submit(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), unit_active()]),
    )
    .unwrap();
    approve1(&mut x, "pp-1", k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Verifying, None));
    x
}

/// The saved wait of pp-1.
fn saved_verify(x: &Executor<Fake>) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    v["plans"][0]["verify"].clone()
}

fn checks(x: &Executor<Fake>) -> usize {
    x.host.log.iter().filter(|l| *l == "check").count()
}

#[test]
fn second_check_pass_pass_is_done() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    assert_eq!(checks(&x), 1);
    let v = saved_verify(&x);
    assert_eq!(v["since"], "2026-11-21T04:00:00Z");
    assert_eq!(v["due"], "2026-11-21T04:05:00Z");
    assert_eq!(v["boot"], "boot-1");
    assert_eq!(x.second_check_wait(), Some(300));
    // Not due: nothing runs, the state stays.
    advance(&mut x, 299);
    assert_eq!(x.second_check_wait(), Some(1));
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-1"), Some(State::Verifying));
    assert_eq!(checks(&x), 1);
    advance(&mut x, 1);
    assert_eq!(x.second_check_wait(), Some(0));
    let out = x.run_next().unwrap();
    assert_eq!((out.state, out.reason), (State::Done, None));
    assert_eq!(checks(&x), 2);
    assert_eq!(
        x.host.log,
        [
            "snapshot",
            "apply 1",
            "unit Restart nginx.service",
            "check",
            "check"
        ]
    );
    // The second check reruns the checks only, and is over.
    assert_eq!(x.second_check_wait(), None);
    assert!(x.run_next().is_none());
    assert_eq!(saved_verify(&x)["started"], true);
}

#[test]
fn second_check_failure_rolls_back_like_the_first() {
    let k = Key::new(1);
    let cases: [(Option<Rollback>, State, Option<&str>); 3] = [
        (
            Some(Rollback::Done),
            State::RolledBack,
            Some(SECOND_CHECK_FAILED),
        ),
        (
            Some(Rollback::NeedsReboot),
            State::AwaitingReboot,
            Some(SECOND_CHECK_FAILED),
        ),
        (None, State::NeedsAttention, Some("rollback_failed")),
    ];
    for (rb, state, reason) in cases {
        let mut x = verifying(&k);
        x.host.rollback_result = rb;
        x.host.check_code = Some("unit_not_active");
        advance(&mut x, SECOND_CHECK);
        let out = x.run_next().unwrap();
        assert_eq!((out.state, out.reason), (state, reason), "{rb:?}");
        assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
        let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
        assert_eq!(v["plans"][0]["failure"], SECOND_CHECK_FAILED);
        assert_eq!(v["plans"][0]["verify"]["check_code"], "unit_not_active");
        assert_eq!(v["plans"][0]["snapshot"], "snap-1");
    }
    // Manual mode: nothing is started, a person decides.
    let mut x = verifying(&k);
    x.cfg.rollback_mode = RollbackMode::Manual;
    x.host.fail_on = Some("check");
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some(ROLLBACK_MANUAL_REQUIRED))
    );
    assert!(!x.host.log.iter().any(|l| l.starts_with("rollback")));
    assert!(x.paused());
}

#[test]
fn a_second_check_that_ran_and_failed_differs_from_one_that_could_not_run() {
    let k = Key::new(1);
    // Every verdict code: the check ran and failed.
    for code in CHECK_VERDICTS {
        let mut x = verifying(&k);
        x.host.check_code = Some(code);
        advance(&mut x, SECOND_CHECK);
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::RolledBack, Some(SECOND_CHECK_FAILED)),
            "{code}"
        );
        assert_eq!(saved_verify(&x)["check_code"], *code);
    }
    // A host error (a bus error, a check kind not available): it could not
    // run, and is rolled back all the same.
    for code in [
        "fake_failure",
        "bus_unavailable",
        "not_implemented",
        "bad_check",
    ] {
        let mut x = verifying(&k);
        x.host.check_code = Some(code);
        advance(&mut x, SECOND_CHECK);
        let out = x.run_next().unwrap();
        assert_eq!(
            (out.state, out.reason),
            (State::RolledBack, Some(SECOND_CHECK_NOT_RUN)),
            "{code}"
        );
        assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
        let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
        assert_eq!(v["plans"][0]["failure"], SECOND_CHECK_NOT_RUN);
        assert_eq!(v["plans"][0]["verify"]["check_code"], code);
    }
    // The state could not be saved before the check: not run either.
    let mut x = verifying(&k);
    advance(&mut x, SECOND_CHECK);
    x.host.crash_after_persists = Some(0);
    let out = x.run_next().unwrap();
    // Nor is a rollback started without `rolling_back` saved: a person
    // decides (and the saved `verifying` runs the check again at a
    // restart).
    assert_eq!(
        (out.state, out.reason),
        (State::NeedsAttention, Some(ROLLBACK_NOT_RECORDED))
    );
    assert!(!x.host.log.iter().any(|l| l.starts_with("rollback")));
    assert!(x.paused());
    assert_eq!(checks(&x), 1, "the checks did not run");
    // The first check keeps the host's code as its failure.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.check_code = Some("unit_not_active");
    submit(
        &mut x,
        &procedure("pp-1", vec![restart_nginx(), unit_active()]),
    )
    .unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().reason, Some("unit_not_active"));
}

#[test]
fn paused_while_verifying_is_a_warning() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    assert!(x.warnings().is_empty());
    x.pause().unwrap();
    assert_eq!(x.warnings(), [pezate_ipc::warning::SECOND_CHECK_PAUSED]);
    x.resume().unwrap();
    assert!(x.warnings().is_empty());
    // Paused with nothing verifying: no warning.
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
    x.pause().unwrap();
    assert!(x.warnings().is_empty());
}

#[test]
fn second_check_state_change_is_saved_rolling_back_before_the_helper() {
    // The rollback helper reads the saved state: the procedure must be
    // `rolling_back` there (never `running`) when it is started.
    let k = Key::new(1);
    let mut x = verifying(&k);
    x.host.fail_on = Some("check");
    advance(&mut x, SECOND_CHECK);
    x.host.first_states.clear();
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    let mut states = x.host.first_states.clone();
    states.dedup();
    assert_eq!(states, ["verifying", "rolling_back", "rolled_back"]);
}

#[test]
fn restart_while_verifying_keeps_the_deadline() {
    let k = Key::new(1);
    let x = verifying(&k);
    let cfg = x.cfg.clone();
    // Before the deadline: still waiting, the same deadline.
    let mut fresh = Fake::new();
    fresh.now = "2026-11-21T04:02:00Z".into();
    let mut y = Executor::restore(cfg.clone(), fresh, &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::Verifying));
    assert_eq!(saved_verify(&y)["due"], "2026-11-21T04:05:00Z");
    assert_eq!(saved_verify(&y).get("rebooted"), None);
    assert_eq!(y.second_check_wait(), Some(180));
    assert!(y.run_next().is_none());
    assert!(y.host.log.is_empty());
    advance(&mut y, 180);
    assert_eq!(y.run_next().unwrap().state, State::Done);
    assert_eq!(y.host.log, ["check"]);

    // The deadline passed while the executor was down: the check runs at
    // once, it is never taken as passed.
    let mut fresh = Fake::new();
    fresh.now = "2026-11-21T09:00:00Z".into();
    fresh.fail_on = Some("check");
    let mut y = Executor::restore(cfg.clone(), fresh, &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::Verifying));
    assert_eq!(y.second_check_wait(), Some(0));
    let out = y.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    assert_eq!(y.host.log, ["waited free", "rollback snap-1"]);
}

#[test]
fn a_second_check_interrupted_by_a_stop_runs_again() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    advance(&mut x, SECOND_CHECK);
    // The save marking the check started is the last that lands.
    x.host.crash_after_persists = Some(1);
    x.host.fail_on = Some("check");
    let _ = x.run_next();
    let saved = x.host.saved.clone();
    let v: serde_json::Value = serde_json::from_slice(&saved).unwrap();
    assert_eq!(v["plans"][0]["state"], "verifying");
    assert_eq!(v["plans"][0]["verify"]["started"], true);
    let mut fresh = Fake::new();
    fresh.now = "2026-11-21T04:06:00Z".into();
    let mut y = Executor::restore(x.cfg.clone(), fresh, &saved).unwrap();
    assert_eq!(saved_verify(&y).get("started"), None);
    assert_eq!(y.run_next().unwrap().state, State::Done);
    assert_eq!(y.host.log, ["check"]);
}

#[test]
fn reboot_while_verifying_is_recorded_and_the_check_still_runs() {
    let k = Key::new(1);
    let x = verifying(&k);
    for (now, wait) in [("2026-11-21T04:01:00Z", 240), ("2026-11-21T05:00:00Z", 0)] {
        let mut fresh = Fake::new();
        fresh.now = now.into();
        fresh.boot = "boot-2".into();
        let mut y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
        assert_eq!(y.state("pp-1"), Some(State::Verifying));
        let v = saved_verify(&y);
        assert_eq!(v["rebooted"], true);
        assert_eq!(v["boot"], "boot-1", "the boot of the wait is kept");
        assert_eq!(v["due"], "2026-11-21T04:05:00Z");
        assert_eq!(y.second_check_wait(), Some(wait));
        advance(&mut y, wait);
        assert_eq!(y.run_next().unwrap().state, State::Done);
        assert_eq!(y.host.log, ["check"]);
    }
    // The same boot: no reboot. An unreadable boot id: not marked either.
    for boot in ["boot-1", ""] {
        let mut fresh = Fake::new();
        fresh.boot = boot.into();
        let y = Executor::restore(x.cfg.clone(), fresh, &x.host.saved).unwrap();
        assert_eq!(saved_verify(&y).get("rebooted"), None, "{boot:?}");
    }
}

#[test]
fn pause_does_not_hold_the_second_check() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    x.pause().unwrap();
    // Not due yet: the wait is still told while paused.
    assert_eq!(x.second_check_wait(), Some(SECOND_CHECK));
    assert!(x.run_next().is_none());
    // Due: it runs while paused, and the procedure is done.
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.second_check_wait(), Some(0));
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(checks(&x), 2);
    assert!(x.paused(), "the check does not resume the executor");
    // Also after a restart while paused.
    let mut x = verifying(&k);
    x.pause().unwrap();
    advance(&mut x, 10 * SECOND_CHECK);
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    y.host.now.clone_from(&x.host.now);
    assert!(y.paused());
    assert_eq!(y.run_next().unwrap().state, State::Done);
}

#[test]
fn a_failed_second_check_rolls_back_while_paused() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    x.pause().unwrap();
    x.host.fail_on = Some("check");
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    // The fake's failure is not a check verdict: `second_check_not_run`.
    assert_eq!(out.reason, Some(SECOND_CHECK_NOT_RUN));
    assert!(x.paused());
}

#[test]
fn pause_stops_new_runs_only() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    x.host.installed = Fake::new().installed;
    submit(&mut x, &procedure("pp-2", vec![])).unwrap();
    assert_eq!(approve1(&mut x, "pp-2", &k).unwrap(), State::Approved);
    x.pause().unwrap();
    advance(&mut x, SECOND_CHECK);
    // pp-1's check runs; pp-2 does not start while paused.
    let out = x.run_next().unwrap();
    assert_eq!((out.plan_id.as_str(), out.state), ("pp-1", State::Done));
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-2"), Some(State::Approved));
    x.resume().unwrap();
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.plan_id.as_str(), out.state),
        ("pp-2", State::Verifying)
    );
}

#[test]
fn a_pause_keeps_who_and_when_until_resume() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    assert_eq!((x.paused_by_uid(), x.paused_at()), (None, None));
    let at = x.host.now.clone();
    x.pause_by(Some(1000)).unwrap();
    assert_eq!(x.paused_by_uid(), Some(1000));
    assert_eq!(x.paused_at(), Some(at.as_str()));
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert_eq!(v["paused_by_uid"], 1000);
    assert_eq!(v["paused_at"], at.as_str());
    // A second pause keeps the first.
    advance(&mut x, 60);
    x.pause_by(Some(1001)).unwrap();
    assert_eq!(x.paused_by_uid(), Some(1000));
    assert_eq!(x.paused_at(), Some(at.as_str()));
    // Kept across a restart.
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert_eq!(y.paused_by_uid(), Some(1000));
    assert_eq!(y.paused_at(), Some(at.as_str()));
    // Cleared by resume, and gone from the saved state.
    x.resume().unwrap();
    assert_eq!((x.paused_by_uid(), x.paused_at()), (None, None));
    let v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    assert!(v.get("paused_by_uid").is_none());
    assert!(v.get("paused_at").is_none());
    // A pause with no requester: the time only.
    x.pause().unwrap();
    assert_eq!(x.paused_by_uid(), None);
    assert!(x.paused_at().is_some());
}

#[test]
fn a_pause_the_executor_made_is_stamped() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    x.host.fail_on = Some("check");
    advance(&mut x, SECOND_CHECK);
    let at = x.host.now.clone();
    let _ = x.run_next().unwrap();
    // Whether the rollback paused the executor or not, the time follows
    // the switch.
    if x.paused() {
        assert_eq!(x.paused_at(), Some(at.as_str()));
        assert_eq!(x.paused_by_uid(), None);
    } else {
        assert_eq!(x.paused_at(), None);
    }
    assert!(!x.pause_origin_unknown());
}

#[test]
fn a_pause_saved_before_its_origin_was_kept_stays_unknown() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.pause_by(Some(1000)).unwrap();
    // A state saved paused without the time or the person (older).
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    let o = v.as_object_mut().unwrap();
    o.remove("paused_at");
    o.remove("paused_by_uid");
    assert_eq!(v["paused"], true);
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut y = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert!(y.paused());
    assert!(y.pause_origin_unknown());
    // Never stamped: a time taken now would look like the executor's own
    // pause. A person's pause while so changes nothing.
    y.pause_by(Some(1001)).unwrap();
    assert_eq!((y.paused_by_uid(), y.paused_at()), (None, None));
    let saved: serde_json::Value = serde_json::from_slice(&y.host.saved).unwrap();
    assert_eq!(saved["paused"], true);
    assert!(saved.get("paused_at").is_none());
    assert!(saved.get("paused_by_uid").is_none());
    // Still unknown at the next start.
    let mut z = Executor::restore(x.cfg.clone(), Fake::new(), &y.host.saved).unwrap();
    assert!(z.pause_origin_unknown());
    assert_eq!(z.paused_at(), None);
    // `resume` ends it; the next pause keeps its origin.
    z.resume().unwrap();
    assert!(!z.pause_origin_unknown());
    let at = z.host.now.clone();
    z.pause().unwrap();
    assert!(!z.pause_origin_unknown());
    assert_eq!(z.paused_at(), Some(at.as_str()));
    // Not paused but holding the executor's reason (never written so):
    // paused at the start, by the executor, stamped.
    let mut v: serde_json::Value = serde_json::from_slice(&x.host.saved).unwrap();
    let o = v.as_object_mut().unwrap();
    o.remove("paused_at");
    o.remove("paused_by_uid");
    o.insert("paused".into(), false.into());
    o.insert("pause_reason".into(), "consecutive_auto_rollbacks".into());
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut w = Executor::restore(x.cfg.clone(), Fake::new(), &bytes).unwrap();
    assert!(w.paused());
    assert!(!w.pause_origin_unknown());
    w.pause().unwrap();
    assert_eq!(w.paused_at(), Some(w.host.now.as_str()));
}

#[test]
fn a_reject_keeps_who_when_and_whether_approved() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    with_packages(&mut x, &["zlib1g"]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    submit(&mut x, &procedure_for("pp-2", "zlib1g", vec![])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    let at = x.host.now.clone();
    x.reject_by("pp-1", Some(1000)).unwrap();
    assert_eq!(
        x.rejected("pp-1"),
        Some(&Rejected {
            at: at.clone(),
            by_uid: Some(1000),
            was_approved: true,
        })
    );
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["state"], "rejected");
    assert_eq!(p["rejected"]["by_uid"], 1000);
    assert_eq!(p["rejected"]["was_approved"], true);
    assert_eq!(p["rejected"]["at"], at.as_str());
    // Not approved yet.
    x.reject("pp-2").unwrap();
    let r = x.rejected("pp-2").unwrap();
    assert!(!r.was_approved);
    assert_eq!(r.by_uid, None);
    // Kept across a restart.
    let y = Executor::restore(x.cfg.clone(), Fake::new(), &x.host.saved).unwrap();
    assert!(y.rejected("pp-1").unwrap().was_approved);
    // A refused reject records nothing.
    assert_eq!(
        x.reject_by("pp-1", Some(1)).unwrap_err().code,
        "cannot_reject"
    );
    assert_eq!(x.rejected("pp-1").unwrap().by_uid, Some(1000));
}

#[test]
fn nothing_else_starts_while_verifying() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    // With the package back at its old version, as pp-2 was made for.
    x.host.installed = Fake::new().installed;
    submit(&mut x, &procedure("pp-2", vec![])).unwrap();
    assert_eq!(approve1(&mut x, "pp-2", &k).unwrap(), State::Approved);
    advance(&mut x, 60);
    assert!(x.run_next().is_none());
    assert_eq!(x.state("pp-2"), Some(State::Approved));
    // A verifying procedure cannot be rejected; pp-2 can.
    assert_eq!(x.reject("pp-1").unwrap_err().code, "cannot_reject");
    advance(&mut x, SECOND_CHECK);
    let out = x.run_next().unwrap();
    assert_eq!((out.plan_id.as_str(), out.state), ("pp-1", State::Done));
    // pp-2 starts now.
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.plan_id.as_str(), out.state),
        ("pp-2", State::Verifying)
    );

    // A placement block stops new runs, not a due second check.
    let mut x = verifying(&k);
    x.host.inside.push("/var/lib/pezate-exec".into());
    x.check_placement("/var/lib/pezate-exec", "/var/log/pezate-exec");
    assert!(x.blocked().is_some());
    advance(&mut x, SECOND_CHECK);
    assert_eq!(x.run_next().unwrap().state, State::Done);
}

#[test]
fn a_clock_set_back_or_unreadable_makes_the_check_due() {
    let k = Key::new(1);
    let mut x = verifying(&k);
    x.host.now = "2026-11-21T03:59:59Z".into();
    assert_eq!(x.second_check_wait(), Some(0));
    assert_eq!(x.run_next().unwrap().state, State::Done);

    let mut x = verifying(&k);
    x.host.now = "not a time".into();
    assert_eq!(x.second_check_wait(), Some(0));
    assert_eq!(x.run_next().unwrap().state, State::Done);

    // A clock already unreadable when the wait begins: due at once.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![unit_active()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.now = "2026-11-21T04:00:00".into();
    assert_eq!(x.run_next().unwrap().state, State::Verifying);
    assert_eq!(saved_verify(&x)["due"], "2026-11-21T04:00:00");
    assert_eq!(x.run_next().unwrap().state, State::Done);
    assert_eq!(checks(&x), 2);
}

fn origin_of(kind: origin::OriginKind) -> origin::Origin {
    use origin::OriginKind as K;
    let found = matches!(kind, K::Archive | K::OtherRepository);
    origin::Origin {
        kind,
        installed_in: if found {
            vec!["x_dists_y_".into()]
        } else {
            vec![]
        },
        target_in: vec!["x_dists_y-security_".into()],
    }
}

fn files_of(kind: origin::FilesKind) -> origin::FilesCheck {
    let changed = u32::from(kind == origin::FilesKind::Changed);
    origin::FilesCheck {
        kind,
        changed,
        missing: 0,
        unreadable: 3,
        walked: 0,
        first: if changed > 0 {
            vec!["/usr/lib/x".into()]
        } else {
            vec![]
        },
        conffiles: 0,
        conffiles_first: vec![],
        conffiles_unread: 0,
        conffiles_unreadable: false,
    }
}

#[test]
fn package_facts_give_marks() {
    use marks::Reason as R;
    use origin::{FilesKind as F, OriginKind as K};
    let k = Key::new(1);
    let cases: &[(Option<K>, Option<F>, &[R])] = &[
        (None, None, &[]),
        (Some(K::Archive), Some(F::Unchanged), &[]),
        (Some(K::SeenBefore), None, &[]),
        // Only in the dpkg status: a fact, not a mark.
        (Some(K::NotInRepository), None, &[]),
        (Some(K::NotInRepository), Some(F::Unchanged), &[]),
        (Some(K::OtherRepository), None, &[R::CustomPackage]),
        (Some(K::Unknown), None, &[R::CustomPackage]),
        (
            Some(K::Archive),
            Some(F::Changed),
            &[R::PackageFilesChanged],
        ),
        (
            Some(K::Archive),
            Some(F::Unknown),
            &[R::PackageFilesChanged],
        ),
        (
            Some(K::NotInRepository),
            Some(F::Changed),
            &[R::PackageFilesChanged],
        ),
        (
            Some(K::NotInRepository),
            Some(F::Unknown),
            &[R::PackageFilesChanged],
        ),
        (
            Some(K::OtherRepository),
            Some(F::Changed),
            &[R::CustomPackage, R::PackageFilesChanged],
        ),
        (
            Some(K::Unknown),
            Some(F::Unknown),
            &[R::CustomPackage, R::PackageFilesChanged],
        ),
    ];
    for (o, f, want) in cases {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.origin = o.map(origin_of);
        x.host.files = f.map(files_of);
        submit(&mut x, &procedure("pp-1", vec![])).unwrap();
        let shown = x.show("pp-1").unwrap();
        origin::check_facts(shown.resolution.as_ref().unwrap()).unwrap();
        let got: Vec<R> = shown.marks.machine.iter().map(|m| m.reason).collect();
        assert_eq!(got, want.to_vec(), "{o:?} {f:?}");
        assert!(shown.marks.machine.iter().all(|m| m.step == 1));
        // A marked custom package waits for the second stage.
        let st = approve1(&mut x, "pp-1", &k).unwrap();
        let expect = if want.is_empty() {
            State::Approved
        } else {
            State::AwaitingSecond
        };
        assert_eq!(st, expect, "{o:?} {f:?}");
    }
}

#[test]
fn a_version_only_in_the_dpkg_status_needs_no_second_stage() {
    use origin::{FilesKind as F, OriginKind as K};
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.origin = Some(origin_of(K::NotInRepository));
    x.host.files = Some(files_of(F::Unchanged));
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    let shown = x.show("pp-1").unwrap();
    let res = shown.resolution.as_ref().unwrap();
    // The fact is still measured and sent; it is only not a mark.
    assert!(res.changes.iter().all(marks::dpkg_only));
    assert!(!marks::has_custom_change(res));
    assert!(shown.marks.machine.is_empty());
    assert!(!shown.marks.needs_second());
    // The plain approval is enough, and the procedure runs.
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    assert_eq!(run_done(&mut x).state, State::Done);
}

#[test]
fn dpkg_only_reads_the_measured_kind_alone() {
    use origin::OriginKind as K;
    let change = |from: Option<&str>, kind: Option<K>| Change {
        name: "libfoo1".into(),
        arch: "amd64".into(),
        from: from.map(str::to_string),
        to: Some("1.1".into()),
        origin: kind.map(origin_of),
        files: None,
    };
    assert!(marks::dpkg_only(&change(
        Some("1.0"),
        Some(K::NotInRepository)
    )));
    for kind in [K::Archive, K::SeenBefore, K::OtherRepository, K::Unknown] {
        assert!(
            !marks::dpkg_only(&change(Some("1.0"), Some(kind))),
            "{kind:?}"
        );
    }
    // Not measured, or not an installed package: nothing to say.
    assert!(!marks::dpkg_only(&change(Some("1.0"), None)));
    assert!(!marks::dpkg_only(&change(None, Some(K::NotInRepository))));
}

#[test]
fn facts_that_change_after_approval_stop_the_run() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.origin = Some(origin_of(origin::OriginKind::Archive));
    x.host.files = Some(files_of(origin::FilesKind::Unchanged));
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    // Someone rebuilds the package after the approval.
    x.host.origin = Some(origin_of(origin::OriginKind::NotInRepository));
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("approval_does_not_match"))
    );
    assert!(x.host.log.is_empty());
    // Only the file facts change: stopped too.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.origin = Some(origin_of(origin::OriginKind::Archive));
    x.host.files = Some(files_of(origin::FilesKind::Unchanged));
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.files = Some(files_of(origin::FilesKind::Changed));
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some("approval_does_not_match"));
    // A pattern pin counted only after an approval that needed no second
    // signer: stopped too, nothing applied.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.origin = Some(origin_of(origin::OriginKind::Archive));
    x.host.files = Some(files_of(origin::FilesKind::Unchanged));
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    assert_eq!(approve1(&mut x, "pp-1", &k).unwrap(), State::Approved);
    x.host.pins_by_pattern = true;
    let out = x.run_next().unwrap();
    assert_eq!(
        (out.state, out.reason),
        (State::Invalid, Some("approval_does_not_match"))
    );
    assert!(x.host.log.is_empty());
    // A hold is still refused, whatever the facts.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.origin = Some(origin_of(origin::OriginKind::Archive));
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.held = vec!["openssl".into()];
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some("held_package_in_transaction"));
}

#[test]
fn fact_marks_go_on_the_package_step() {
    use marks::Reason as R;
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host
        .installed
        .push(("libssl3".into(), "3.0.13-0ubuntu3.1".into()));
    // A dependency that is not a step of its own: on the first upgrade.
    x.host.extra = Some(Change {
        name: "libdep1".into(),
        arch: "amd64".into(),
        from: Some("1.0".into()),
        to: Some("1.1".into()),
        origin: Some(origin_of(origin::OriginKind::OtherRepository)),
        files: None,
    });
    x.host.origin = Some(origin_of(origin::OriginKind::Archive));
    x.host.pins_by_pattern = true;
    let second = Step::Package(PackageStep {
        action: PackageAction::Upgrade,
        name: "libssl3".into(),
        from: "3.0.13-0ubuntu3.1".into(),
        to: Some("3.0.13-0ubuntu3.2".into()),
        cves: vec![],
    });
    submit(&mut x, &procedure("pp-1", vec![second])).unwrap();
    let shown = x.show("pp-1").unwrap();
    assert_eq!(
        shown.marks.machine,
        vec![
            marks::Mark {
                step: 1,
                reason: R::CustomPackage
            },
            marks::Mark {
                step: 1,
                reason: R::PinnedByPattern
            },
        ]
    );
    // The same facts on the second package's own change: on its step.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host
        .installed
        .push(("libssl3".into(), "3.0.13-0ubuntu3.1".into()));
    x.host.origin = Some(origin_of(origin::OriginKind::Unknown));
    let second = Step::Package(PackageStep {
        action: PackageAction::Upgrade,
        name: "libssl3".into(),
        from: "3.0.13-0ubuntu3.1".into(),
        to: Some("3.0.13-0ubuntu3.2".into()),
        cves: vec![],
    });
    submit(&mut x, &procedure("pp-1", vec![second])).unwrap();
    let shown = x.show("pp-1").unwrap();
    let steps: Vec<usize> = shown.marks.machine.iter().map(|m| m.step).collect();
    assert_eq!(steps, vec![1, 2]);
    assert_eq!(shown.marks.second_stage(), vec![1, 2]);
}

#[test]
fn bad_facts_are_refused_by_the_check() {
    let mut r = Resolution {
        changes: vec![Change {
            name: "a1".into(),
            arch: "amd64".into(),
            from: None,
            to: Some("1".into()),
            origin: Some(origin_of(origin::OriginKind::Archive)),
            files: None,
        }],
        pins_by_pattern: false,
    };
    assert_eq!(origin::check_facts(&r), Err("facts_on_new_package"));
    r.changes[0].from = Some("0".into());
    assert_eq!(origin::check_facts(&r), Ok(()));
    r.changes[0].origin = Some(origin::Origin {
        kind: origin::OriginKind::NotInRepository,
        installed_in: vec!["x_".into()],
        target_in: vec![],
    });
    assert_eq!(origin::check_facts(&r), Err("bad_package_facts"));
    r.changes[0].origin = Some(origin::Origin {
        kind: origin::OriginKind::Archive,
        installed_in: vec!["x/y".into()],
        target_in: vec![],
    });
    assert_eq!(origin::check_facts(&r), Err("bad_package_facts"));
    r.changes[0].origin = None;
    r.changes[0].files = Some(origin::FilesCheck {
        kind: origin::FilesKind::Unchanged,
        changed: 1,
        missing: 0,
        unreadable: 0,
        walked: 0,
        first: vec![],
        conffiles: 0,
        conffiles_first: vec![],
        conffiles_unread: 0,
        conffiles_unreadable: false,
    });
    assert_eq!(origin::check_facts(&r), Err("bad_package_facts"));
    r.changes[0].files = Some(origin::FilesCheck {
        kind: origin::FilesKind::Changed,
        changed: 9,
        missing: 0,
        unreadable: 0,
        walked: 0,
        first: (0..6).map(|i| format!("/f{i}")).collect(),
        conffiles: 0,
        conffiles_first: vec![],
        conffiles_unread: 0,
        conffiles_unreadable: false,
    });
    assert_eq!(origin::check_facts(&r), Err("bad_package_facts"));
    // Configuration files: exactly the first ones, absolute and sorted.
    let conf = |count: u32, first: &[&str]| origin::FilesCheck {
        kind: origin::FilesKind::Unchanged,
        changed: 0,
        missing: 0,
        unreadable: 0,
        walked: 0,
        first: vec![],
        conffiles: count,
        conffiles_first: first.iter().map(|p| p.to_string()).collect(),
        conffiles_unread: 0,
        conffiles_unreadable: false,
    };
    let six: Vec<String> = (0..6).map(|i| format!("/etc/c{i}")).collect();
    let six: Vec<&str> = six.iter().map(String::as_str).collect();
    for (count, first, ok) in [
        (2, &["/etc/a", "/etc/b"][..], true),
        (9, &six[..5], true),
        (9, &six[..], false),
        (9, &six[..4], false),
        (1, &[][..], false),
        (0, &["/etc/a"][..], false),
        (2, &["/etc/b", "/etc/a"][..], false),
        (2, &["/etc/a", "/etc/a"][..], false),
        (1, &["etc/a"][..], false),
    ] {
        r.changes[0].files = Some(conf(count, first));
        let want = if ok { Ok(()) } else { Err("bad_package_facts") };
        assert_eq!(origin::check_facts(&r), want, "{count} {first:?}");
    }
    let long = format!("/{}", "a".repeat(pezate_plan_model::MAX_PATH));
    r.changes[0].files = Some(conf(1, &[&long]));
    assert_eq!(origin::check_facts(&r), Err("bad_package_facts"));
    // Lines of the list not read: bounded, with or without paths.
    for (count, unread, ok) in [
        (0, 1, true),
        (2, 3, true),
        (0, origin::MAX_CONFFILES_UNREAD, true),
        (0, origin::MAX_CONFFILES_UNREAD + 1, false),
        (2, u32::MAX, false),
    ] {
        let first = if count > 0 {
            &["/etc/a", "/etc/b"][..]
        } else {
            &[][..]
        };
        let mut f = conf(count, first);
        f.conffiles_unread = unread;
        r.changes[0].files = Some(f);
        let want = if ok { Ok(()) } else { Err("bad_package_facts") };
        assert_eq!(origin::check_facts(&r), want, "{count} {unread}");
    }
    // The list could not be read as a whole: only with no paths and no
    // count.
    for (count, unread, ok) in [(0, 0, true), (0, 1, false), (2, 0, false), (2, 3, false)] {
        let first = if count > 0 {
            &["/etc/a", "/etc/b"][..]
        } else {
            &[][..]
        };
        let mut f = conf(count, first);
        f.conffiles_unread = unread;
        f.conffiles_unreadable = true;
        r.changes[0].files = Some(f);
        let want = if ok { Ok(()) } else { Err("bad_package_facts") };
        assert_eq!(origin::check_facts(&r), want, "{count} {unread}");
    }
}

#[test]
fn conffiles_unreadable_is_left_out_of_the_wire_when_false() {
    let mut f = files_of(origin::FilesKind::Unchanged);
    let json = serde_json::to_string(&f).unwrap();
    assert!(!json.contains("conffiles_unreadable"), "{json}");
    // A message from before the field is read as false.
    let old = r#"{"kind":"unchanged","changed":0,"missing":0,"unreadable":3}"#;
    let back: origin::FilesCheck = serde_json::from_str(old).unwrap();
    assert!(!back.conffiles_unreadable);
    assert_eq!(back, f);
    f.conffiles_unreadable = true;
    let json = serde_json::to_string(&f).unwrap();
    assert!(json.contains("\"conffiles_unreadable\":true"), "{json}");
    let back: origin::FilesCheck = serde_json::from_str(&json).unwrap();
    assert!(back.conffiles_unreadable);
    // Never a mark.
    let a = Change {
        name: "libfoo1".into(),
        arch: "amd64".into(),
        from: Some("1.0".into()),
        to: Some("1.1".into()),
        origin: None,
        files: Some(files_of(origin::FilesKind::Unchanged)),
    };
    let mut b = a.clone();
    b.files = Some(f);
    assert_eq!(crate::marks::fact_marks(&a), crate::marks::fact_marks(&b));
}

#[test]
fn conffiles_unread_is_left_out_of_the_wire_when_zero() {
    let mut f = files_of(origin::FilesKind::Unchanged);
    let json = serde_json::to_string(&f).unwrap();
    assert!(!json.contains("conffiles_unread"), "{json}");
    // A message from before the field is still read, as zero.
    let back: origin::FilesCheck = serde_json::from_str(&json).unwrap();
    assert_eq!(back, f);
    f.conffiles_unread = 3;
    let json = serde_json::to_string(&f).unwrap();
    assert!(json.contains("\"conffiles_unread\":3"), "{json}");
    let back: origin::FilesCheck = serde_json::from_str(&json).unwrap();
    assert_eq!(back.conffiles_unread, 3);
}

/// The default health checks.
mod defaults;
/// The executor's own fetch unit in the default check
/// `failed_units_increased`.
mod own_fetch;

/// The manual rollback a person signs.
mod manual_rollback;

/// No rollback while an unsettled apply may still be at work; holds
/// refused at V1.
mod rollback_wait;

/// The scripts of script steps: checked on receipt, still refused at V1.
mod scripts;

/// The fixed operations of Level-A: refused at V1 until their helper exists.
mod fixed_ops;

/// The auditor's result: outcome, kinds and lines, the plan-wide mark of
/// a procedure not reviewed, and `fetch`.
mod audit;

/// The configuration the planner used against the executor's at V1, and
/// the configuration read again at V2.
mod config_reload;

/// The units restarted during a run by something other than the
/// procedure.
mod restarted_outside;

/// The watch after applying: restarts by itself of the touched units.
mod restart_watch;

/// The procedures the auditor never answered for.
mod audit_overdue;

/// The snapshot permission, checked reading only at start and at V1.
mod snapshot_access;

/// File steps the executor itself cannot write: refused at V1 and V2
/// until the root helper exists.
mod file_helper;
/// An approval with an empty or absent signature is refused (wire,
/// approve time, V2).
mod unsigned_approval;

/// The root subvolume recorded at step 0, and the btrfs program.
mod default_subvol;

/// An installed version changed before running: refused and `invalid`
/// at `show`, `show_second` and both approvals.
mod installed_changed;

/// Gate 1 of the boot-pin and boot-part checks at V1 and V2, and the checks
/// after the reboot of a rollback (the booted subvolume, the running kernel).
mod boot_gate;

/// The read-only warning that the running kernel is older than an
/// installed one (`running_kernel_older`).
mod running_kernel;

/// A stop of a protected-stop unit is refused at V1 and V2
/// (`stop_of_protected_unit`); restart and reload are not.
mod protected_stop;

/// After the reboot of a rollback, the state's target and its ID must be
/// what the last `rollback_result` in the audit log names.
mod landing_log;

/// Golden values shared with the root rollback helper.
mod helper_wire;

#[test]
fn an_automount_line_is_a_place_told_and_refused() {
    // `boot::FSTAB_AUTOMOUNT`, by its value until it is in every tree.
    assert!(PLACEMENT_DETAILS.contains(&"fstab_automount"));
    assert!(!PLACEMENT_UNKNOWN_DETAILS.contains(&"fstab_automount"));
    assert_eq!(placement_code("fstab_automount"), STATE_INSIDE_SNAPSHOT);
    assert_eq!(placement_code(FSTAB_NOAUTO), STATE_INSIDE_SNAPSHOT);
}

#[test]
fn walked_files_do_not_change_old_hashes() {
    // A resolution as an executor without the `walked` count wrote it.
    let old = r#"{"changes":[{"name":"a1","arch":"amd64","from":"0","to":"1","files":{"kind":"unchanged","changed":0,"missing":1,"unreadable":2}}]}"#;
    let r: Resolution = serde_json::from_str(old).unwrap();
    assert_eq!(r.changes[0].files.as_ref().unwrap().walked, 0);
    let bytes = plan::canonical_of(&r).unwrap();
    assert!(!String::from_utf8_lossy(&bytes).contains("walked"));
    let h = txn_hash(&r).unwrap();
    // The same hash as the old bytes themselves, re-canonicalized.
    let v: serde_json::Value = serde_json::from_str(old).unwrap();
    assert_eq!(h, plan::hash_bytes(&plan::canonical_of(&v).unwrap()));
    // A non-zero count is part of the hash.
    let mut w = r.clone();
    w.changes[0].files.as_mut().unwrap().walked = 3;
    assert_ne!(txn_hash(&w).unwrap(), h);
    let back: Resolution = serde_json::from_slice(&plan::canonical_of(&w).unwrap()).unwrap();
    assert_eq!(back, w);
}

// The whole package state after the apply.

/// Run `pp-1` (one openssl upgrade) with `on_apply` changing the machine
/// as the apply finishes, and `curl` and `vim` installed besides.
fn run_with_side_change(on_apply: fn(&mut Fake)) -> (Executor<Fake>, Outcome) {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.installed.push(("curl".into(), "7.0".into()));
    x.host.installed.push(("vim".into(), "9.0".into()));
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.on_apply = Some(on_apply);
    let out = x.run_next().unwrap();
    (x, out)
}

fn assert_rolled_back_unexpected(x: &Executor<Fake>, out: &Outcome) -> serde_json::Value {
    assert_eq!(out.state, State::RolledBack, "{:?}", out.reason);
    assert_eq!(out.reason, Some(UNEXPECTED_PACKAGE_CHANGE));
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
    let p = saved_plan(x, "pp-1");
    assert_eq!(p["failure"], UNEXPECTED_PACKAGE_CHANGE);
    p["unexpected"].clone()
}

#[test]
fn an_unplanned_upgrade_during_the_apply_rolls_back() {
    let (x, out) = run_with_side_change(|f| {
        f.installed.retain(|(n, _)| n != "curl");
        f.installed.push(("curl".into(), "7.1".into()));
    });
    let u = assert_rolled_back_unexpected(&x, &out);
    assert_eq!(
        u,
        serde_json::json!({
            "changes": [{"name": "curl", "kind": "version", "before": "7.0", "after": "7.1"}],
            "total": 1
        })
    );
}

#[test]
fn an_unplanned_removal_or_new_package_rolls_back() {
    let (x, out) = run_with_side_change(|f| {
        f.installed.retain(|(n, _)| n != "vim");
        f.installed.push(("zsh".into(), "5.9".into()));
    });
    let u = assert_rolled_back_unexpected(&x, &out);
    assert_eq!(u["total"], 2);
    assert_eq!(
        u["changes"][0],
        serde_json::json!({"name": "vim", "kind": "version", "before": "9.0"})
    );
    assert_eq!(
        u["changes"][1],
        serde_json::json!({"name": "zsh", "kind": "version", "after": "5.9"})
    );
}

#[test]
fn changed_holds_or_architectures_roll_back() {
    let (x, out) = run_with_side_change(|f| f.held.push("vim".into()));
    let u = assert_rolled_back_unexpected(&x, &out);
    assert_eq!(
        u["changes"],
        serde_json::json!([{"name": "vim", "kind": "held_added"}])
    );
    let (x, out) = run_with_side_change(|f| f.ambiguous.push("curl".into()));
    let u = assert_rolled_back_unexpected(&x, &out);
    // curl left the installed list and became ambiguous.
    assert_eq!(
        u["changes"],
        serde_json::json!([
            {"name": "curl", "kind": "version", "before": "7.0"},
            {"name": "curl", "kind": "ambiguous_added"},
        ])
    );
}

#[test]
fn a_dependency_not_at_its_version_rolls_back_and_a_planned_one_keeps_its_code() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.installed.push(("libssl3".into(), "1".into()));
    x.host.extra = Some(Change {
        name: "libssl3".into(),
        arch: "amd64".into(),
        from: Some("1".into()),
        to: Some("3".into()),
        origin: None,
        files: None,
    });
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.on_apply = Some(|f| {
        f.installed.retain(|(n, _)| n != "libssl3");
        f.installed.push(("libssl3".into(), "2".into()));
    });
    let out = x.run_next().unwrap();
    let u = assert_rolled_back_unexpected(&x, &out);
    assert_eq!(
        u["changes"],
        serde_json::json!([{"name": "libssl3", "kind": "version", "before": "1", "after": "2",
            "expected": "3"}])
    );
    // The package the procedure names, not at its version: its own code,
    // with the facts saved all the same.
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.fail_on = Some("wrong_version");
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some("installed_version_differs"));
    let p = saved_plan(&x, "pp-1");
    assert_eq!(
        p["unexpected"]["changes"],
        serde_json::json!([{"name": "openssl", "kind": "version",
            "before": "3.0.13-0ubuntu3.1", "after": "3.0.13-0ubuntu3.1",
            "expected": "3.0.13-0ubuntu3.2"}])
    );
    // A clean run saves nothing.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(run_done(&mut x).state, State::Done);
    assert!(saved_plan(&x, "pp-1").get("unexpected").is_none());
}

#[test]
fn unexpected_changes_are_capped() {
    let (x, out) = run_with_side_change(|f| {
        for i in 0..40 {
            f.installed.push((format!("pkg{i:02}"), "1".into()));
        }
    });
    let u = assert_rolled_back_unexpected(&x, &out);
    assert_eq!(u["total"], 40);
    let changes = u["changes"].as_array().unwrap();
    assert_eq!(changes.len(), pezate_ipc::MAX_REPORTED);
    assert_eq!(changes[0]["name"], "pkg00");
    assert_eq!(changes[31]["name"], "pkg31");
}

#[test]
fn a_busy_package_manager_refuses_before_any_change() {
    let k = Key::new(1);
    for (busy, error, code) in [
        (true, None, PACKAGE_MANAGER_BUSY),
        (
            false,
            Some("proc_locks_unreadable"),
            "proc_locks_unreadable",
        ),
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        x.host.busy = busy;
        x.host.busy_error = error;
        let out = x.run_next().unwrap();
        assert_eq!((out.state, out.reason), (State::Invalid, Some(code)));
        assert!(x.host.log.is_empty(), "{:?}", x.host.log);
        assert_eq!(x.host.package_reads.get(), 0);
        assert_eq!(x.host.busy_asked, 1);
        assert!(!x.paused());
        assert!(saved_plan(&x, "pp-1")["snapshot"].is_null());
    }
}

// After a rollback, report the units only.

#[test]
fn units_not_running_after_a_rollback_are_listed_and_never_started() {
    let k = Key::new(1);
    for (active_after, want) in [
        (vec!["ssl-helper.service"], vec!["nginx.service"]),
        (vec![], vec!["nginx.service", "ssl-helper.service"]),
        (vec!["nginx.service", "ssl-helper.service"], vec![]),
    ] {
        let mut x = exec(SecondSigner::Same, &[&k]);
        x.host.pkg_units = vec![("openssl".into(), vec!["ssl-helper.service".into()])];
        x.host.active = vec!["nginx.service".into(), "ssl-helper.service".into()];
        x.host.fail_on = Some("unit");
        x.host.rollback_result = Some(Rollback::NeedsReboot);
        submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
        approve1(&mut x, "pp-1", &k).unwrap();
        assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
        // The fake host takes no look at /boot: the wait is not watched.
        assert_eq!(x.warnings(), [pezate_ipc::warning::BOOT_WATCH_UNAVAILABLE]);
        let mut host = Fake::new();
        host.boot = "boot-2".into();
        host.position = position(Some("43"), Some("43"));
        host.root = Some(ON_TARGET);
        host.active = active_after.iter().map(|u| u.to_string()).collect();
        let y = Executor::restore(x.cfg.clone(), host, &x.host.saved).unwrap();
        assert_eq!(y.state("pp-1"), Some(State::RolledBack));
        let p = saved_plan(&y, "pp-1");
        let listed: Vec<String> = p
            .get("units_not_running")
            .map(|v| serde_json::from_value(v.clone()).unwrap())
            .unwrap_or_default();
        assert_eq!(listed, want);
        let warned = y
            .warnings()
            .contains(&pezate_ipc::warning::UNITS_NOT_RUNNING_AFTER_ROLLBACK);
        assert_eq!(warned, !want.is_empty());
        // Nothing was started, stopped or reloaded.
        assert!(
            !y.host.log.iter().any(|l| l.starts_with("unit ")),
            "{:?}",
            y.host.log
        );
        assert_eq!(y.host.starts, 0);
    }
}

/// Rolls back procedure pp-1 (watching nginx.service and
/// ssl-helper.service) and restores the executor after the reboot on
/// `host`.
fn rolled_back_on(host: Fake) -> Executor<Fake> {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.pkg_units = vec![("openssl".into(), vec!["ssl-helper.service".into()])];
    x.host.active = vec!["nginx.service".into(), "ssl-helper.service".into()];
    x.host.fail_on = Some("unit");
    x.host.rollback_result = Some(Rollback::NeedsReboot);
    submit(&mut x, &procedure("pp-1", vec![restart_nginx()])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    assert_eq!(x.run_next().unwrap().state, State::AwaitingReboot);
    let mut host = host;
    host.boot = "boot-2".into();
    host.position = position(Some("43"), Some("43"));
    host.root = Some(ON_TARGET);
    let y = Executor::restore(x.cfg.clone(), host, &x.host.saved).unwrap();
    assert_eq!(y.state("pp-1"), Some(State::RolledBack));
    y
}

fn saved_list(x: &Executor<Fake>, field: &str) -> Vec<String> {
    saved_plan(x, "pp-1")
        .get(field)
        .map(|v| serde_json::from_value(v.clone()).unwrap())
        .unwrap_or_default()
}

#[test]
fn an_activating_unit_after_a_rollback_is_listed_only_as_starting() {
    let mut host = Fake::new();
    host.active = vec!["ssl-helper.service".into()];
    host.starting = vec!["nginx.service".into()];
    let y = rolled_back_on(host);
    assert_eq!(saved_list(&y, "units_starting"), ["nginx.service"]);
    assert!(saved_list(&y, "units_not_running").is_empty());
    assert_eq!(
        y.warnings(),
        [pezate_ipc::warning::UNITS_STARTING_AFTER_ROLLBACK]
    );
    assert_eq!(y.host.starts, 0);
}

#[test]
fn starting_and_stopped_units_after_a_rollback_are_listed_apart() {
    // Stopping, inactive and unreadable go to units_not_running; starting
    // to units_starting.
    let mut host = Fake::new();
    host.active = vec![];
    host.starting = vec!["nginx.service".into()];
    host.stopping = vec!["ssl-helper.service".into()];
    let y = rolled_back_on(host);
    assert_eq!(saved_list(&y, "units_starting"), ["nginx.service"]);
    assert_eq!(saved_list(&y, "units_not_running"), ["ssl-helper.service"]);
    assert_eq!(
        y.warnings(),
        [
            pezate_ipc::warning::UNITS_NOT_RUNNING_AFTER_ROLLBACK,
            pezate_ipc::warning::UNITS_STARTING_AFTER_ROLLBACK,
        ]
    );
    let mut host = Fake::new();
    host.active = vec![];
    host.starting = vec!["ssl-helper.service".into()];
    let y = rolled_back_on(host);
    assert_eq!(saved_list(&y, "units_starting"), ["ssl-helper.service"]);
    assert_eq!(saved_list(&y, "units_not_running"), ["nginx.service"]);
    let mut host = Fake::new();
    host.starting = vec!["nginx.service".into()];
    host.fact_error = Some("unit_active");
    let y = rolled_back_on(host);
    assert!(saved_list(&y, "units_starting").is_empty());
    assert_eq!(
        saved_list(&y, "units_not_running"),
        ["nginx.service", "ssl-helper.service"]
    );
    assert!(!y.host.log.iter().any(|l| l.starts_with("unit ")));
}

// The same record on a repeated show.

fn shown_id(shown: &Shown) -> String {
    let v: serde_json::Value = serde_json::from_str(&shown.record).unwrap();
    v["approval_id"].as_str().unwrap().to_string()
}

#[test]
fn show_hands_out_the_same_record_for_ten_minutes() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    let first = x.show("pp-1").unwrap();
    advance(&mut x, 599);
    let again = x.show("pp-1").unwrap();
    assert_eq!(again, first);
    assert_eq!(x.host.ids, 1);
    // The record still works, once.
    let sig = k.sign(first.record.as_bytes());
    assert_eq!(
        x.approve("pp-1", &first.plan_hash, first.txn_hash.as_deref(), &sig),
        Ok(State::Approved)
    );
    assert!(saved_plan(&x, "pp-1").get("issued_at").is_none());
}

#[test]
fn show_issues_a_new_record_after_ten_minutes_a_change_or_a_clock_set_back() {
    let k = Key::new(1);
    type Tweak = fn(&mut Executor<Fake>);
    let cases: [(&str, Tweak); 4] = [
        ("ten minutes", |x| advance(x, 600)),
        ("resolution changed", |x| {
            x.host.installed.push(("libssl3".into(), "1".into()));
            x.host.extra = Some(Change {
                name: "libssl3".into(),
                arch: "amd64".into(),
                from: Some("1".into()),
                to: Some("3".into()),
                origin: None,
                files: None,
            })
        }),
        ("clock set back", |x| {
            x.host.now = "2026-11-21T03:59:59Z".into()
        }),
        ("clock unreadable", |x| x.host.now = String::new()),
    ];
    for (what, tweak) in cases {
        let mut x = exec(SecondSigner::Same, &[&k]);
        submit(&mut x, &procedure("pp-1", vec![])).unwrap();
        let old = x.show("pp-1").unwrap();
        tweak(&mut x);
        let new = x.show("pp-1").unwrap();
        assert_ne!(shown_id(&new), shown_id(&old), "{what}");
        // One record per plan: the old id is refused now.
        let old_sig = k.sign(old.record.as_bytes());
        assert_eq!(
            x.approve("pp-1", &old.plan_hash, new.txn_hash.as_deref(), &old_sig),
            Err(no("invalid_signature")),
            "{what}"
        );
        let sig = k.sign(new.record.as_bytes());
        assert_eq!(
            x.approve("pp-1", &new.plan_hash, new.txn_hash.as_deref(), &sig),
            Ok(State::Approved),
            "{what}"
        );
    }
}

#[test]
fn the_check_before_running_resolves_with_its_own_package_read() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    // Showing resolves without it.
    approve1(&mut x, "pp-1", &k).unwrap();
    assert!(x.host.checked_with.borrow().is_empty());
    let out = run_done(&mut x);
    assert_eq!(out.state, State::Done);
    assert_eq!(*x.host.checked_with.borrow(), vec![INV.to_string()]);
    // Still one read for V2, one before and one after the apply.
    assert_eq!(x.host.package_reads.get(), 3);
}

#[test]
fn a_failed_apply_keeps_what_did_change_and_rolls_back() {
    let k = Key::new(1);
    let mut x = exec(SecondSigner::Same, &[&k]);
    x.host.installed.push(("libssl3".into(), "1".into()));
    x.host.extra = Some(Change {
        name: "libssl3".into(),
        arch: "amd64".into(),
        from: Some("1".into()),
        to: Some("3".into()),
        origin: None,
        files: None,
    });
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    // openssl got there, libssl3 did not: the update stopped halfway.
    x.host.on_apply = Some(|f| {
        f.installed.retain(|(n, _)| n != "libssl3");
        f.installed.push(("libssl3".into(), "1".into()));
    });
    x.host.apply_error = Some("owner_changed_during_apply");
    let out = x.run_next().unwrap();
    assert_eq!(out.state, State::RolledBack);
    assert_eq!(out.reason, Some("owner_changed_during_apply"));
    assert_eq!(x.host.log.last().unwrap(), "rollback snap-1");
    let p = saved_plan(&x, "pp-1");
    assert_eq!(p["failure"], "owner_changed_during_apply");
    assert_eq!(
        p["unexpected"],
        serde_json::json!({"changes": [{"name": "openssl", "kind": "version",
            "before": "3.0.13-0ubuntu3.1", "after": "3.0.13-0ubuntu3.2",
            "expected": "3.0.13-0ubuntu3.2"}], "total": 1})
    );
    // One that changed nothing saves nothing.
    let mut x = exec(SecondSigner::Same, &[&k]);
    submit(&mut x, &procedure("pp-1", vec![])).unwrap();
    approve1(&mut x, "pp-1", &k).unwrap();
    x.host.fail_on = Some("apply");
    let out = x.run_next().unwrap();
    assert_eq!(out.reason, Some("fake_failure"));
    assert!(saved_plan(&x, "pp-1").get("unexpected").is_none());
}

/// No procedure starts while the host holds, whatever `paused` says; a
/// resume is refused then.
mod host_hold;
// The display classes of `needs_attention` and the refusal while dpkg was
// interrupted.
mod restore_class;

/// `signers.d` read again before every signature is verified: a key
/// removed stops working without a restart.
mod signers_reload;

mod diff_backup;
/// The restore backend bound into the approval records, and its change
/// at a start.
mod restore_backend;

/// `[host] protection_level`: applies only on hosts declared PL0 or PL1.
mod protection_level;

/// A start with a lowered protection level makes what waited `invalid`.
mod level_lowered;

/// The `none` host before it may run: the placement lift, the boot id
/// kept with approvals, and gate 1 in two parts.
mod restore_none;

/// Depth-A (irreversible apply) on a `none` host.
mod irreversible;

/// The count limits on applies and rollbacks, and the pause after
/// automatic rollbacks in a row.
mod limits;

// Stage 2: hand-offs, stored apart and never applied.
mod stages;

/// The executor's look at the boot files: step 0, the end of the steps,
/// the switch, and the watch while awaiting the reboot.
mod boot_watch;
/// Ended procedures leave the saved state.
mod prune;

/// The part-way state of a package in the record of what changed.
mod after_state;
/// Automatic approval on a host declared PL0.
mod auto_approval;
/// `repositories.custom_packages`: refused or marked.
mod custom_packages;
/// Keeping a stuck procedure as it is (`pezate keep`).
mod keep;
/// What a failed rollback switch may have left (`left_behind`).
mod left_behind;
/// The package allow list at V1 and V2.
mod package_allow;
/// File steps never target a directory the executor's sandbox replaces.
mod sandbox_paths;
/// A newer procedure for the same package: `superseded`, or refused.
mod superseded;

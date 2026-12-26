// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The checks, in their fixed order. The first that fails ends the run:
//! nothing after it is read, and nothing runs.

use crate::host::Failed;
use std::ffi::OsString;

use pezate_approval::record::{self, RestoreBackend, Stage1, StepRef};
use pezate_approval::Verified;
use pezate_config::{SecondSigner, SnapshotBackend};
use pezate_exec_host::{mountinfo, snapper};
use pezate_plan_model::trial::{self, Trial, TrialStep};
use pezate_plan_model::{self as plan, Procedure, ScriptStep, Step};

use crate::codes::*;
use crate::host::{Accounts, Host, Input, Kind, Lock, ReadFail, StoreFile, UnitFacts};
use crate::store::{self, Arm, Inner, Markers, Outer, StepResult};
use crate::{instance, places};

/// The least free space on `/` before a script step, in bytes.
pub const MIN_FREE_BYTES: u64 = 1024 * 1024 * 1024;

/// What a run ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// One of [`crate::codes::CODES`].
    pub code: &'static str,
    /// The plan, once the instance name was read.
    pub plan_id: Option<String>,
    /// The step, once the instance name was read.
    pub step: Option<usize>,
    /// Whether this run wrote the step's result.
    pub wrote_result: bool,
}

impl Outcome {
    /// The process exit status.
    pub fn exit_code(&self) -> u8 {
        exit_code(self.code)
    }

    /// The one journal line (no untrusted text: only the code, the plan id
    /// and the step, all of fixed shapes).
    pub fn journal_line(&self) -> String {
        let prio = if is_success(self.code) { 6 } else { 3 };
        let mut s = format!("<{prio}>pezate-runner code={}", self.code);
        if let (Some(p), Some(n)) = (&self.plan_id, self.step) {
            s.push_str(&format!(" plan_id={p} step={n}"));
        }
        s
    }
}

/// A unit a script step declares, with what it does to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRef {
    /// `start`, `stop`, `restart`, `reload`, `enable` or `disable`.
    pub verb: String,
    /// The unit's name.
    pub name: String,
}

/// The units a script step declares. The procedure format has no such
/// list yet, so a script step declares none; when it gains one (signed
/// with the procedure), it is read here.
pub fn declared_units(_s: &ScriptStep) -> Vec<UnitRef> {
    Vec::new()
}

/// Check 7: each declared unit, as systemd loads it (its `Id` and every
/// alias in `Names`), is not refused by name, and a unit the step stops or
/// disables is not protected, by any of its names or of the units bound to
/// it. A unit that cannot be loaded is refused.
pub fn units_ok(host: &mut dyn Host, units: &[UnitRef]) -> Result<Vec<UnitFacts>, &'static str> {
    use pezate_unit_policy as up;
    let mut out = Vec::new();
    for u in units {
        let f = host.unit(&u.name).map_err(|_| UNIT_UNKNOWN)?;
        let all: Vec<&String> = std::iter::once(&f.id).chain(&f.names).collect();
        if all.iter().any(|n| up::is_refused_unit(n)) {
            return Err(UNIT_ALIAS_DENIED);
        }
        if matches!(u.verb.as_str(), "stop" | "disable")
            && all
                .iter()
                .chain(f.dependents.iter().collect::<Vec<_>>().iter())
                .any(|n| up::is_protected_stop_unit(n))
        {
            return Err(PROTECTED_UNIT_DENIED);
        }
        out.push(f);
    }
    Ok(out)
}

/// The state of a run as it goes.
struct Run<'a> {
    host: &'a mut dyn Host,
    plan_id: String,
    step: usize,
    /// The lock is held: a refusal may be written as the step's result.
    may_write: bool,
    result: StepResult,
}

type Check<T> = Result<T, &'static str>;

impl Run<'_> {
    fn input(&self, what: Input, exec_uid: u32, missing: &'static str) -> Check<Vec<u8>> {
        match self.host.input(&self.plan_id, what, exec_uid) {
            Ok(Some(b)) => Ok(b),
            Ok(None) => Err(missing),
            Err(ReadFail::TooLarge) => Err(INPUT_TOO_LARGE),
            Err(ReadFail::Unreadable) => Err(INPUT_UNREADABLE),
        }
    }

    fn verify(
        &self,
        signers: &[pezate_approval::Signer],
        msg: &[u8],
        sig: &[u8],
    ) -> Check<Verified> {
        pezate_approval::verify(signers, msg, sig).map_err(|_| SIGNATURE_INVALID)
    }

    fn read_result(&self, step: usize) -> Check<Option<StepResult>> {
        let f = StoreFile::Result {
            plan_id: &self.plan_id,
            step,
        };
        match self.host.read_store(f) {
            Ok(None) => Ok(None),
            Ok(Some(b)) => store::StepResult::parse(&b, &self.plan_id, step)
                .map(Some)
                .ok_or(OUTCOME_UNKNOWN),
            Err(Failed) => Err(OUTCOME_UNKNOWN),
        }
    }
}

/// Facts kept from the checks for the last writes.
struct Passed {
    markers: Markers,
    first: Stage1,
    snapshot: Option<u32>,
    root_subvol_id: u64,
}

/// Run every check for the instance in `args` (`argv`: the program and
/// `%i`). `format` is the host's package format, for the procedure's shape
/// checks.
pub fn run(args: &[OsString], host: &mut dyn Host, format: pezate_pkgver::Format) -> Outcome {
    let end = |code, plan_id: Option<String>, step| Outcome {
        code,
        plan_id,
        step,
        wrote_result: false,
    };
    // 1. Root, and the instance name.
    if host.uid() != Some(0) {
        return end(NOT_ROOT, None, None);
    }
    let parsed = match args {
        [_, name] => name.to_str().and_then(instance::parse),
        _ => None,
    };
    let Some((plan_id, step)) = parsed else {
        return end(BAD_INSTANCE, None, None);
    };
    // 1b. Alone in a PID namespace of its own (`PrivatePIDs=yes`): pid 1,
    // and no other process in /proc. systemd ignores a setting it does
    // not know, so the unit file alone proves nothing.
    if host.pid() != 1 || host.proc_pids().as_deref() != Some(&[1]) {
        return end(SANDBOX_UNAVAILABLE, Some(plan_id), Some(step));
    }
    let mut r = Run {
        host,
        result: StepResult::new(&plan_id, step, ""),
        plan_id,
        step,
        may_write: false,
    };
    let code = match checks(&mut r, format) {
        Ok(p) => finish(&mut r, p),
        Err(c) => c,
    };
    let mut wrote = false;
    let mut code = code;
    if r.may_write {
        r.result.code = code.to_string();
        r.result.ended_at = r.host.now().map(pezate_ipc::utc::format);
        let f = StoreFile::Result {
            plan_id: &r.plan_id,
            step: r.step,
        };
        match r
            .result
            .to_bytes()
            .ok_or(Failed)
            .and_then(|b| r.host.create_store(f, &b))
        {
            Ok(created) => wrote = created,
            Err(Failed) => code = STATE_WRITE_FAILED,
        }
    }
    Outcome {
        code,
        plan_id: Some(r.plan_id),
        step: Some(r.step),
        wrote_result: wrote,
    }
}

/// The checks 2 to 13 (and 1's step bound, once the procedure is read).
fn checks(r: &mut Run<'_>, format: pezate_pkgver::Format) -> Check<Passed> {
    // 2. The store, the in-snapshot markers' place, the lock, the
    // configuration.
    r.host
        .store_placement()
        .map_err(|_| STATE_INSIDE_SNAPSHOT)?;
    let table = r.host.mountinfo().ok_or(MARKER_OUTSIDE_SNAPSHOT)?;
    let root = r.host.facts("/").map_err(|_| MARKER_OUTSIDE_SNAPSHOT)?;
    let root_subvol_id = mountinfo::parse_root(&table)
        .map_err(|_| MARKER_OUTSIDE_SNAPSHOT)?
        .id();
    let inner_dir = r
        .host
        .facts(crate::INNER_DIR)
        .map_err(|_| RUNNER_STORE_UNHEALTHY)?;
    if inner_dir.kind != Kind::Dir || inner_dir.uid != 0 || inner_dir.mode & 0o077 != 0 {
        return Err(RUNNER_STORE_UNHEALTHY);
    }
    let held =
        mountinfo::holding_mount(&table, crate::INNER_DIR).map_err(|_| MARKER_OUTSIDE_SNAPSHOT)?;
    if !held.is_root() || held.covered || inner_dir.dev != root.dev {
        return Err(MARKER_OUTSIDE_SNAPSHOT);
    }
    match r.host.lock() {
        Lock::Held => r.may_write = true,
        Lock::Busy => return Err(BUSY),
        Lock::Failed => return Err(RUNNER_STORE_UNHEALTHY),
    }
    let cfg = r.host.config().map_err(|_| CONFIG_INVALID)?;
    // The configuration has no time limit key yet: the default applies.
    r.result.runtime_limit_secs = Some(instance::runtime_limit(None).ok_or(CONFIG_INVALID)?);
    if !cfg.level_b.enabled {
        return Err(LEVEL_B_DISABLED);
    }
    let acc: Accounts = r.host.accounts().map_err(|_| ACCOUNTS_UNREADABLE)?;
    let now = r.host.now().ok_or(CLOCK_INVALID)?;

    // 3. The stage-1 signature over the raw bytes, then the record, then
    // the procedure.
    let s1_raw = r.input(Input::Stage1, acc.exec_uid, INPUT_MISSING)?;
    let s1_sig = r.input(Input::Stage1Sig, acc.exec_uid, INPUT_MISSING)?;
    let signers = r
        .host
        .signers(&cfg.approval.signers)
        .map_err(|_| SIGNERS_UNREADABLE)?;
    let v1 = r.verify(&signers, &s1_raw, &s1_sig)?;
    let first = record::parse_stage1(&s1_raw).map_err(|_| RECORD_INVALID)?;
    if first.plan_id != r.plan_id {
        return Err(WRONG_PLAN);
    }
    r.result.approval_id = Some(first.approval_id.clone());
    let backend = match cfg.snapshot.backend {
        SnapshotBackend::Snapper => RestoreBackend::Snapper,
        SnapshotBackend::None => RestoreBackend::None,
        SnapshotBackend::DiffBackup => RestoreBackend::DiffBackup,
    };
    if first.restore_backend != backend {
        return Err(RESTORE_BACKEND_CHANGED);
    }
    let p_raw = r.input(Input::Procedure, acc.exec_uid, INPUT_MISSING)?;
    let proc: Procedure = plan::parse(&p_raw).map_err(|e| match e.code {
        "not_canonical" => PLAN_NOT_CANONICAL,
        _ => PLAN_INVALID,
    })?;
    plan::validate(&proc, &plan::Context { format }).map_err(|_| PLAN_INVALID)?;
    let plan_hash = plan::hash(&proc).map_err(|_| PLAN_INVALID)?;
    if first.plan_hash != plan_hash
        || proc.plan_id != r.plan_id
        || first.not_after != proc.expires_at
        || first.inventory_hash != proc.inventory_hash
    {
        return Err(PLAN_HASH_MISMATCH);
    }
    r.result.plan_hash = Some(plan_hash.clone());
    // From root's file, not from one the executor owns; missing or
    // unusable is the same refusal as another host.
    let host_id = r.host.host_id().map_err(|_| WRONG_HOST)?;
    if first.host_id != host_id || proc.host_id != host_id {
        return Err(WRONG_HOST);
    }
    let not_after = pezate_ipc::utc::parse(&first.not_after).ok_or(RECORD_INVALID)?;
    if now >= not_after {
        return Err(APPROVAL_EXPIRED);
    }
    if r.step >= proc.steps.len() {
        return Err(BAD_INSTANCE);
    }

    // 4. The step, the tombstone, its one-time marker, the order, the
    // approval's markers.
    let Some(Step::LevelB(script)) = proc.steps.get(r.step) else {
        return Err(STEP_NOT_LEVEL_B);
    };
    let script = script.clone();
    r.result.canon_sha256 = Some(script.canon_sha256.clone());
    // The tombstone comes before an earlier result: once the procedure
    // was rolled back, every step is refused as rolled back, also a step
    // that already ran, never answered as already done.
    match r.host.tombstone(&r.plan_id) {
        Ok(false) => {}
        Ok(true) => return Err(APPROVAL_ROLLED_BACK),
        Err(_) => return Err(RUNNER_STORE_UNHEALTHY),
    }
    if let Some(earlier) = r.read_result(r.step)? {
        return Err(store::earlier_result(
            &earlier,
            &first.approval_id,
            &plan_hash,
            &script.canon_sha256,
        ));
    }
    let scripts: Vec<usize> = proc
        .steps
        .iter()
        .enumerate()
        .filter(|(_, s)| matches!(s, Step::LevelB(_)))
        .map(|(i, _)| i)
        .collect();
    for &i in scripts.iter().filter(|&&i| i < r.step) {
        let ran = r.read_result(i)?.is_some_and(|e| {
            e.code == RAN
                && e.approval_id.as_deref() == Some(first.approval_id.as_str())
                && e.plan_hash.as_deref() == Some(plan_hash.as_str())
        });
        if !ran {
            return Err(STEP_OUT_OF_ORDER);
        }
    }
    let id = first.approval_id.clone();
    let outer = r.host.read_store(StoreFile::Outer { approval_id: &id });
    let inner = r.host.read_store(StoreFile::Inner { approval_id: &id });
    let markers = store::read_markers(
        outer.as_ref().map(|o| o.as_deref()).map_err(|_| Failed),
        inner.as_ref().map(|o| o.as_deref()).map_err(|_| Failed),
        &id,
        &r.plan_id,
        &plan_hash,
        root_subvol_id,
    );
    match &markers {
        Markers::Refuse(c) => return Err(c),
        Markers::First if scripts.first() != Some(&r.step) => return Err(STEP_OUT_OF_ORDER),
        _ => {}
    }

    // 5. The second stage covers the step.
    let s2_raw = r.input(Input::Stage2, acc.exec_uid, SECOND_STAGE_MISSING)?;
    let s2_sig = r.input(Input::Stage2Sig, acc.exec_uid, SECOND_STAGE_MISSING)?;
    let v2 = r.verify(&signers, &s2_raw, &s2_sig)?;
    let second = record::parse_stage2(&s2_raw).map_err(|_| RECORD_INVALID)?;
    record::check_stage2_for(&second, &first, &proc).map_err(|e| match e.code {
        "trial_missing" => TRIAL_MISSING,
        _ => SECOND_STAGE_MISSING,
    })?;
    let step_hash = plan::step_hash(&Step::LevelB(script.clone())).map_err(|_| PLAN_INVALID)?;
    let sref: StepRef = second
        .steps
        .iter()
        .find(|s| s.index as usize == r.step && s.step_hash == step_hash)
        .cloned()
        .ok_or(SECOND_STAGE_MISSING)?;
    if cfg.approval.second_signer == SecondSigner::Other
        && !pezate_approval::different_signers(&v1, &v2)
    {
        return Err(SECOND_SIGNER_SAME);
    }

    // 6. The trial record and the scripts.
    let want = first.trial_sha256.clone().ok_or(TRIAL_MISSING)?;
    let t_raw = r
        .input(Input::Trial, acc.exec_uid, TRIAL_MISSING)
        .map_err(|_| TRIAL_MISSING)?;
    if trial::trial_sha256(&t_raw) != want {
        return Err(TRIAL_MISSING);
    }
    let t: Trial = record::parse_trial(&t_raw, &proc).map_err(|_| TRIAL_MISSING)?;
    let item: TrialStep = t.step(r.step).cloned().ok_or(TRIAL_MISSING)?;
    let item_hash = trial::trial_step_hash(&item).map_err(|_| TRIAL_MISSING)?;
    if sref.trial_step_hash.as_deref() != Some(item_hash.as_str()) {
        return Err(TRIAL_MISSING);
    }
    let b_raw = r
        .input(Input::Scripts, acc.exec_uid, SCRIPT_HASH_MISMATCH)
        .map_err(|_| SCRIPT_HASH_MISMATCH)?;
    let bundles = pezate_ipc::parse_scripts(&b_raw).map_err(|_| SCRIPT_HASH_MISMATCH)?;
    pezate_ipc::verify_scripts(&proc, &bundles).map_err(|_| SCRIPT_HASH_MISMATCH)?;
    if script.canon_version != plan::LEVEL_B_CANON_VERSION {
        return Err(SCRIPT_HASH_MISMATCH);
    }

    // 7. The units the step declares.
    let units = units_ok(r.host, &declared_units(&script))?;
    r.result.units_checked = declared_units(&script)
        .into_iter()
        .zip(units)
        .map(|(u, f)| store::UnitChecked {
            name: u.name,
            id: f.id,
            names: f.names,
        })
        .collect();

    // 8. Where it writes.
    if !places::paths_ok(&*r.host, &item, &table, root.dev) {
        return Err(PATH_NOT_ALLOWED);
    }

    // 9. The snapshot.
    let snapshot = match backend {
        RestoreBackend::None => None,
        // A diff backup copies packages and their conffiles only, never
        // what a script writes: no script runs on such a host.
        RestoreBackend::DiffBackup => return Err(RESTORE_BACKEND_CHANGED),
        RestoreBackend::Snapper => Some(our_snapshot(
            r,
            &cfg.snapshot.config,
            acc.exec_uid,
            not_after,
        )?),
    };
    match &markers {
        Markers::Continue(o) | Markers::Advance(o) if o.snapshot != snapshot => {
            return Err(SNAPSHOT_CHANGED);
        }
        _ => {}
    }

    // 10. The bash.
    if !places::bash_ok(&*r.host, &item) {
        return Err(BASH_MISMATCH);
    }
    r.result.bash_sha256 = Some(item.bash_sha256.clone());

    // 11. The sandbox: shown at 1b (the unit's `PrivatePIDs=` took
    // effect, so this systemd has it). Reading back the script unit's
    // properties comes with starting it.

    // 12. The state before.
    if !places::prestate_ok(&*r.host, &item) {
        return Err(PRESTATE_MISMATCH);
    }

    // 13. Free space.
    if r.host.free_bytes("/").is_none_or(|b| b < MIN_FREE_BYTES) {
        return Err(DISK_SPACE_LOW);
    }
    Ok(Passed {
        markers,
        first,
        snapshot,
        root_subvol_id,
    })
}

/// Check 9 with snapper: the newest snapshot the executor's uid made (by
/// number and by date) is a single snapshot labelled for this plan
/// ([`snapper::check_ours`]), made no earlier than the approval's
/// `not_after` less the longest validity of a procedure.
fn our_snapshot(r: &mut Run<'_>, config: &str, exec_uid: u32, not_after: i64) -> Check<u32> {
    let raw = r
        .host
        .snapshots(config, exec_uid)
        .map_err(|_| SNAPSHOT_NOT_OURS)?;
    let list = snapper::parse_list(&raw).map_err(|_| SNAPSHOT_NOT_OURS)?;
    let mine: Vec<&snapper::SnapshotInfo> = list
        .iter()
        .filter(|s| s.uid == exec_uid && s.number != 0)
        .collect();
    let newest = mine
        .iter()
        .max_by_key(|s| s.number)
        .ok_or(SNAPSHOT_NOT_OURS)?;
    if mine.iter().any(|s| s.date > newest.date) {
        return Err(SNAPSHOT_NOT_OURS);
    }
    let one = raw
        .iter()
        .find(|s| s.0 == newest.number)
        .ok_or(SNAPSHOT_NOT_OURS)?;
    let n = snapper::SnapshotNumber::new(newest.number).map_err(|_| SNAPSHOT_NOT_OURS)?;
    snapper::check_ours(one, &r.plan_id, n, exec_uid).map_err(|_| SNAPSHOT_NOT_OURS)?;
    if newest.date < not_after - plan::MAX_VALIDITY_SECS {
        return Err(SNAPSHOT_NOT_OURS);
    }
    Ok(newest.number)
}

/// After every check: the approval's markers in their fixed order, then
/// the fixed end of this version.
fn finish(r: &mut Run<'_>, p: Passed) -> &'static str {
    let id = p.first.approval_id.clone();
    let first_step = u32::try_from(r.step).unwrap_or(u32::MAX);
    let outer = |state| Outer {
        schema: store::OUTER_SCHEMA.to_string(),
        state,
        approval_id: id.clone(),
        plan_id: p.first.plan_id.clone(),
        plan_hash: p.first.plan_hash.clone(),
        snapshot: p.snapshot,
        root_subvol_id: p.root_subvol_id,
        first_step,
    };
    let bytes = |o: &Outer| pezate_plan_model::canonical_of(o).map_err(|_| Failed);
    let write = |r: &mut Run<'_>| -> Result<(), Failed> {
        match &p.markers {
            Markers::First => {
                let f = StoreFile::Outer { approval_id: &id };
                if !r.host.create_store(f, &bytes(&outer(Arm::Arming))?)? {
                    return Err(Failed);
                }
                let inner = Inner {
                    schema: store::INNER_SCHEMA.to_string(),
                    approval_id: id.clone(),
                    plan_hash: p.first.plan_hash.clone(),
                    snapshot: p.snapshot,
                };
                let ib = pezate_plan_model::canonical_of(&inner).map_err(|_| Failed)?;
                if !r
                    .host
                    .create_store(StoreFile::Inner { approval_id: &id }, &ib)?
                {
                    return Err(Failed);
                }
                r.host.replace_store(f, &bytes(&outer(Arm::Armed))?)
            }
            Markers::Advance(o) => {
                let mut o = o.clone();
                o.state = Arm::Armed;
                r.host
                    .replace_store(StoreFile::Outer { approval_id: &id }, &bytes(&o)?)
            }
            Markers::Continue(_) => Ok(()),
            Markers::Refuse(_) => Err(Failed),
        }
    };
    match write(r) {
        Ok(()) => NOT_YET_EXECUTABLE,
        Err(Failed) => STATE_WRITE_FAILED,
    }
}

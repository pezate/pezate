// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's side of automatic approval ([`crate::auto`]): the
//! decision when a procedure starts waiting, the checks again just before
//! step 0, and the check after the packages were applied.

use std::collections::BTreeSet;

use crate::auto::{
    self, check_facts, check_shape, check_transaction, AutoApproval, AutoNote, NoteKind,
    PolicyInForce, Refusal, SecurityGate,
};
use crate::data_judge::{self, DataJudge, DataVerdicts, When};
use crate::marks::Marks;
use crate::{
    Entry, Executor, Host, HostError, Packages, Procedure, Refused, Resolution, RollbackMode, State,
};
use pezate_approval::Signer;
use pezate_plan_model::protection_level::{Declaration, ProtectionLevel};

const PL0: Declaration = Declaration::Declared(ProtectionLevel::Pl0);

impl<H: Host> Executor<H> {
    /// Install the security-update gate (the executor starts with
    /// [`auto::NotYet`]; the daemon installs the real one at start).
    /// Whatever the gate, an automatic procedure is applied only after
    /// the executor compared the real `.deb` files the gate reads with
    /// the SHA-256 of the signed stanzas ([`auto::check_debs`]), just
    /// before step 0 and again right before the apply.
    pub fn set_auto_gate(&mut self, gate: Box<dyn SecurityGate>) {
        self.auto_gate = gate;
    }

    /// Whether the security-update gate can find a security update:
    /// false with [`crate::auto::NotYet`], so nothing is approved automatically.
    pub fn auto_gate_ready(&self) -> bool {
        self.auto_gate.ready()
    }

    /// Install the judge of whether a package holds data (the executor
    /// starts with [`data_judge::NotReady`], which cannot tell for any
    /// package). Only code calls this: no setting, policy, environment
    /// variable or argument chooses the judge.
    pub fn set_data_judge(&mut self, judge: Box<dyn DataJudge>) {
        self.data_judge = judge;
    }

    /// Whether a judge that can tell is installed: false with
    /// [`data_judge::NotReady`], the judge the executor starts with.
    pub fn data_judge_ready(&self) -> bool {
        self.data_judge.ready()
    }

    /// Whether the packages of a procedure hold data, as judged when it
    /// started waiting for approval; `None` on a `PL0` host, where
    /// nothing is judged.
    pub fn data_verdicts(&self, plan_id: &str) -> Option<&DataVerdicts> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .and_then(|e| e.data_verdicts.as_ref())
    }

    /// The automatic approval of a procedure, when it has one.
    pub fn auto_approval(&self, plan_id: &str) -> Option<&AutoApproval> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .and_then(|e| e.auto.as_ref())
    }

    /// Why a procedure was not, or is no longer, approved automatically.
    pub fn auto_note(&self, plan_id: &str) -> Option<&AutoNote> {
        self.plans
            .iter()
            .find(|e| e.proc.plan_id == plan_id)
            .and_then(|e| e.auto_note.as_ref())
    }

    /// Read the automatic-approval policy once, so that the host knows
    /// (and logs) whether it is in force; nothing is decided.
    pub fn auto_refresh(&mut self) {
        if let Ok(s) = self.current_signers() {
            let _ = self.read_auto_policy(&s);
        }
    }

    /// The host's [`Host::auto_policy`], with the gate's readiness told
    /// first ([`Host::auto_gate_seen`]): whoever reads the policy (the
    /// decision when a plan arrives, the checks before step 0, the reread
    /// for `status`) also looks at the gate's roots again, so what the
    /// host shows of the gate is never older than the policy it read.
    fn read_auto_policy(&mut self, signers: &[Signer]) -> Result<PolicyInForce, &'static str> {
        let ready = self.auto_gate.ready();
        self.host.auto_gate_seen(ready);
        self.host.auto_policy(signers)
    }

    /// The automatic decision for a procedure that has just started
    /// waiting for approval (`pending` with the auditor's result). Made
    /// once: a procedure decided before (approved, refused or withdrawn)
    /// is left as it is. `Ok(true)`: approved automatically and saved
    /// (the audit log has `auto_approved` before the state). `Ok(false)`:
    /// it waits for a person; unless automatic approval is not asked for
    /// at all, why is saved with it (`auto_not_eligible`); a procedure
    /// marked overdue for the auditor's result before it came is one of
    /// these ([`auto::AUTO_AUDIT_OVERDUE`]). `Err` only when
    /// the plan is unknown or the state could not be saved.
    pub fn auto_decide(&mut self, plan_id: &str) -> Result<bool, Refused> {
        {
            let e = self.entry(plan_id)?;
            if e.state != State::Pending
                || e.auditor.is_none()
                || e.auto.is_some()
                || e.auto_note.is_some()
            {
                return Ok(false);
            }
        }
        if self.hand_offs.iter().any(|h| h.plan_id == plan_id) {
            return Ok(false);
        }
        let now = self.now();
        let decided = self.auto_conditions(plan_id, &now);
        // The resolution may have made it `invalid` (an installed version
        // changed): nothing more to say.
        if self.entry(plan_id)?.state != State::Pending {
            return Ok(false);
        }
        match decided {
            Ok(None) => Ok(false),
            Ok(Some(a)) => {
                self.seq += 1;
                let seq = self.seq;
                let boot = self.host.boot_id().ok();
                let e = self.entry(plan_id)?;
                e.auto = Some(a);
                e.issued = None;
                e.issued_at = None;
                e.issued_boot = None;
                e.approved_boot = boot;
                e.approved_seq = seq;
                e.state = State::Approved;
                e.approved_at.get_or_insert(now);
                self.persist()?;
                Ok(true)
            }
            Err(r) => {
                let e = self.entry(plan_id)?;
                e.auto_note = Some(AutoNote {
                    kind: NoteKind::NotEligible,
                    code: r.code.to_string(),
                    detail: auto::clean_detail(r.detail.as_deref()),
                    at: now,
                });
                self.persist()?;
                Ok(false)
            }
        }
    }

    /// The policy in force, the executor's own state and the declared
    /// level: conditions 1 to 3 of [`auto`]. `Ok(None)` when automatic
    /// approval is not asked for. Used for the decision and again just
    /// before step 0, so a host marked as a likely copy
    /// ([`Executor::set_host_id_cloned`]) is refused at both.
    fn auto_policy_now(&mut self) -> Result<Option<PolicyInForce>, Refusal> {
        // The keys in `signers.d` now: removing the key that signed the
        // policy stops it at once.
        let signers = self
            .current_signers()
            .map_err(|_| Refusal::new(auto::POLICY_SIGNER_UNKNOWN))?;
        let policy = match self.read_auto_policy(&signers) {
            Err(auto::AUTO_MODE_OFF) => return Ok(None),
            Err(code) => return Err(Refusal::new(code)),
            Ok(p) => p,
        };
        if self.paused {
            return Err(Refusal::new(auto::AUTO_PAUSED));
        }
        // A copy of another machine holds that machine's policy and
        // state: no decision without a person, and none carried over.
        if self.host_id_cloned {
            return Err(Refusal::new(auto::AUTO_HOST_CLONED));
        }
        // Only a method that restores everything is ever automatic: the
        // method configured decides, never the file system (a diff
        // backup chosen on a btrfs host is still a partial restore).
        if self.cfg.restore_backend != crate::RestoreBackend::Snapper {
            return Err(Refusal::new(auto::POLICY_BACKEND_MISMATCH));
        }
        // The polkit rules are looked at again here (not only the last
        // answer): removed or rewritten since, nothing is approved.
        if !self.holds().is_empty() || self.blocked().is_some() || self.recheck_rules().is_some() {
            return Err(Refusal::new(auto::AUTO_HOST_BLOCKED));
        }
        if self.cfg.protection_level != PL0 {
            return Err(Refusal::new(auto::NOT_PL0));
        }
        // The configuration refuses this pair; checked here too, as a
        // failure of an automatic apply must roll back without a person.
        if self.cfg.rollback_mode != RollbackMode::Auto {
            return Err(Refusal::new(auto::AUTO_ROLLBACK_MANUAL));
        }
        if policy.count_24h >= auto::AUTO_MAX_PER_DAY {
            return Err(Refusal::new(auto::AUTO_DAILY_CAP));
        }
        Ok(Some(policy))
    }

    fn auto_conditions(
        &mut self,
        plan_id: &str,
        now: &str,
    ) -> Result<Option<AutoApproval>, Refusal> {
        let Some(policy) = self.auto_policy_now()? else {
            return Ok(None);
        };
        let (proc, auditor) = {
            let e = self
                .entry(plan_id)
                .map_err(|r| Refusal::at(auto::AUTO_RESOLVE_FAILED, r.code))?;
            auto::check_stage(e.stage)?;
            let a = e
                .auditor
                .clone()
                .ok_or(Refusal::new(auto::AUTO_NOT_REVIEWED))?;
            // A result that came after the procedure was marked overdue
            // is kept and shown, and the procedure waits for a person.
            if e.audit_overdue_at.is_some() {
                return Err(Refusal::new(auto::AUTO_AUDIT_OVERDUE));
            }
            (e.proc.clone(), a)
        };
        if now >= proc.expires_at.as_str() {
            return Ok(None);
        }
        let res = match self.resolve_unchanged(plan_id, &proc) {
            Ok(Some(r)) => r,
            Ok(None) => return Err(Refusal::new(auto::AUTO_STEP_NOT_ALLOWED)),
            Err(r) if r.code == "removal_in_transaction" => {
                return Err(Refusal::new(auto::AUTO_REMOVAL))
            }
            Err(r) => return Err(Refusal::at(auto::AUTO_RESOLVE_FAILED, r.code)),
        };
        let pkgs = self
            .host
            .packages()
            .map_err(|h| Refusal::at(auto::AUTO_RESOLVE_FAILED, h.code))?;
        let facts = self.auto_transaction(&proc, &auditor, &res, &pkgs, When::Decide)?;
        if self.boot_gate(&proc, Some(&res)).is_err() {
            let code = self.boot_refusal.as_ref().map(|b| b.code);
            return Err(Refusal {
                code: auto::AUTO_BOOT_PART,
                detail: code.map(str::to_string),
            });
        }
        Ok(Some(AutoApproval {
            policy_sha256: policy.policy_sha256,
            policy_id: policy.policy_id,
            not_after: policy.not_after,
            decided_at: now.to_string(),
            protection_level: PL0.code().to_string(),
            facts_sha256: facts.facts_sha256,
            packages: facts.packages,
            count_24h: policy.count_24h,
            native_arch: facts.native_arch,
            homedir_leftovers: facts.homedir_leftovers,
            post_check: None,
            data_rules: self.data_verdicts(plan_id).map(|v| v.rules.clone()),
        }))
    }

    /// Conditions 4 to 6 of [`auto`] for `res`, the transaction resolved
    /// now: the procedure's shape, the restarted units, the transaction
    /// and the security-update gate; then, on a host not declared `PL0`,
    /// whether a package holds data ([`Executor::auto_data`]). The
    /// gate's facts when all pass. The judge of the data is asked last
    /// and only when every condition before it passed: judging reads
    /// the host and takes time, and a procedure that waits for a person
    /// anyway must not cause it.
    fn auto_transaction(
        &mut self,
        proc: &Procedure,
        auditor: &pezate_ipc::AuditResult,
        res: &Resolution,
        pkgs: &Packages,
        at: When,
    ) -> Result<auto::GateFacts, Refusal> {
        // The transaction first, so that a new package or a held one gets
        // its own code rather than the mark it also carries.
        check_transaction(res, &pkgs.held)?;
        let marks = Marks::audited(proc, auditor, Some(res));
        check_shape(proc, auditor, marks.needs_second())?;
        if res.pins_by_pattern {
            return Err(Refusal::new(auto::AUTO_MARKED));
        }
        // After the marks, so that a marked procedure keeps its code. An
        // installed version found only in the dpkg status is not a mark,
        // but it is never approved with no person: only the kind the
        // executor measured is read.
        if let Some(c) = res.changes.iter().find(|c| crate::marks::dpkg_only(c)) {
            return Err(Refusal::at(auto::AUTO_INSTALLED_NOT_IN_LISTS, &c.name));
        }
        self.auto_units(proc, res)?;
        let facts = self.auto_gate.check(res)?;
        check_facts(res, &facts)?;
        self.auto_data(&proc.plan_id, res, &facts, at)?;
        Ok(facts)
    }

    /// On a host not declared `PL0`: every package of `res` is judged
    /// now ([`data_judge::judge`], with the source names of the gate's
    /// facts; nothing read before is used again), and only a transaction
    /// whose packages all hold no data passes ([`data_judge::check`]).
    /// The judgement made at the decision is kept with the procedure,
    /// whatever it says. On a `PL0` host the fixed list of names decides
    /// ([`auto::is_data_package`]): the judge is not asked and nothing
    /// is kept.
    pub(crate) fn auto_data(
        &mut self,
        plan_id: &str,
        res: &Resolution,
        facts: &auto::GateFacts,
        at: When,
    ) -> Result<(), Refusal> {
        if self.cfg.protection_level == PL0 {
            return Ok(());
        }
        let v = data_judge::judge(self.data_judge.as_mut(), res, &facts.packages, at);
        let checked = data_judge::check(&v);
        if at == When::Decide {
            if let Ok(e) = self.entry(plan_id) {
                e.data_verdicts = Some(v);
            }
        }
        checked
    }

    /// Every unit the procedure restarts is a `.service` that a package of
    /// the transaction ships (its file list, as for the default checks).
    fn auto_units(&self, proc: &Procedure, res: &Resolution) -> Result<(), Refusal> {
        let wanted = auto::restarts(proc);
        if wanted.is_empty() {
            return Ok(());
        }
        let mut shipped = BTreeSet::new();
        for c in &res.changes {
            let units = self
                .host
                .package_units(&c.name, Some(&c.arch))
                .map_err(|h| Refusal::at(auto::AUTO_UNIT_NOT_IN_RESULT, h.code))?;
            shipped.extend(units);
        }
        match wanted
            .iter()
            .find(|u| !u.ends_with(".service") || !shipped.contains(*u))
        {
            Some(u) => Err(Refusal::at(auto::AUTO_UNIT_NOT_IN_RESULT, u)),
            None => Ok(()),
        }
    }

    /// Just before step 0, before anything else of the approval is used:
    /// the policy, the state and the level again. A failure takes the
    /// automatic approval back (the procedure waits for a person).
    pub(crate) fn auto_before_run(&mut self, a: &AutoApproval) -> Result<(), &'static str> {
        if a.protection_level != PL0.code() {
            return Err(auto::NOT_PL0);
        }
        let policy = self
            .auto_policy_now()
            .map_err(|r| r.code)?
            .ok_or(auto::AUTO_MODE_OFF)?;
        if policy.policy_sha256 != a.policy_sha256 {
            return Err(auto::POLICY_CHANGED);
        }
        Ok(())
    }

    /// Just before step 0, with the transaction resolved for the run and
    /// the one read of the package state: the shape, the transaction and
    /// the gate again, with the same facts as at the decision.
    pub(crate) fn auto_before_run_transaction(
        &mut self,
        e: &Entry,
        a: &AutoApproval,
        res: Option<&Resolution>,
        pkgs: &Packages,
    ) -> Result<(), &'static str> {
        auto::check_stage(e.stage).map_err(|r| r.code)?;
        let res = res.ok_or(auto::AUTO_STEP_NOT_ALLOWED)?;
        let auditor = e.auditor.as_ref().ok_or(auto::AUTO_NOT_REVIEWED)?;
        let facts = self
            .auto_transaction(&e.proc, auditor, res, pkgs, When::BeforeRun)
            .map_err(|r| r.code)?;
        if facts.facts_sha256 != a.facts_sha256 || facts.packages != a.packages {
            return Err(auto::AUTO_FACTS_CHANGED);
        }
        // The real `.deb` files: the package manager puts them in its
        // cache (best effort; a missing file fails the comparison), and
        // each must have the SHA-256 of its signed stanza.
        let _ = self.host.diff_fetch(res);
        self.auto_debs(a)
    }

    /// The real `.deb` files the gate reads now against the approval's
    /// SHA-256 of each package ([`auto::check_debs`]).
    fn auto_debs(&mut self, a: &AutoApproval) -> Result<(), &'static str> {
        let seen = self
            .auto_gate
            .debs(&a.packages)
            .map_err(|_| auto::AUTO_DEB_UNVERIFIED)?;
        auto::check_debs(&a.packages, &seen).map_err(|r| r.code)
    }

    /// Right before the transaction of an automatic procedure is
    /// applied: the real `.deb` files once more ([`auto::check_debs`]);
    /// a difference fails the run ([`auto::AUTO_DEB_UNVERIFIED`]), which
    /// rolls it back. A procedure without an automatic approval passes.
    pub(crate) fn auto_before_apply(&mut self, idx: usize) -> Result<(), HostError> {
        let Some(a) = self.plans.get(idx).and_then(|e| e.auto.clone()) else {
            return Ok(());
        };
        self.auto_debs(&a).map_err(|code| HostError { code })
    }

    /// V2's refusal `code` for an automatic procedure taken back: the
    /// procedure is `pending` again, without its automatic approval, and
    /// waits for a person (never approved automatically again).
    pub(crate) fn auto_withdraw(&mut self, idx: usize, code: &'static str) {
        let now = self.now();
        if let Some(e) = self.plans.get_mut(idx) {
            e.auto = None;
            e.approved_at = None;
            e.approved_boot = None;
            e.auto_note = Some(AutoNote {
                kind: NoteKind::Withdrawn,
                code: code.to_string(),
                detail: None,
                at: now,
            });
        }
    }

    /// Right after the packages of an automatic procedure were applied,
    /// before the health checks: the security-update gate gives the same
    /// facts as at the decision, the installed versions are the
    /// transaction's, and no name of the data list came in. Any difference
    /// fails the run ([`auto::AUTO_POST_CHECK_FAILED`]), which rolls it
    /// back; the result is saved with the procedure. A procedure without
    /// an automatic approval passes.
    pub(crate) fn auto_after_apply(
        &mut self,
        idx: usize,
        res: &Resolution,
    ) -> Result<(), HostError> {
        let Some(a) = self.plans.get(idx).and_then(|e| e.auto.clone()) else {
            return Ok(());
        };
        let result = self.auto_after_apply_check(&a, res);
        if let Some(Some(auto)) = self.plans.get_mut(idx).map(|e| e.auto.as_mut()) {
            auto.post_check = Some(result.err().unwrap_or("ok").to_string());
        }
        match result {
            Ok(()) => Ok(()),
            Err(_) => Err(HostError {
                code: auto::AUTO_POST_CHECK_FAILED,
            }),
        }
    }

    fn auto_after_apply_check(
        &mut self,
        a: &AutoApproval,
        res: &Resolution,
    ) -> Result<(), &'static str> {
        match self.auto_gate.check(res) {
            Ok(f) if f.facts_sha256 == a.facts_sha256 && f.packages == a.packages => {}
            _ => return Err(auto::POST_FACTS),
        }
        let pkgs = self.host.packages().map_err(|_| auto::POST_VERSIONS)?;
        for c in &res.changes {
            if pkgs.version(&c.name).ok().flatten() != c.to.as_deref() {
                return Err(auto::POST_VERSIONS);
            }
        }
        // dpkg's own record of what came in: each package at its version,
        // with the source name of the gate's facts (the data list was
        // matched with that name).
        let installed = self
            .auto_gate
            .installed(&a.packages)
            .map_err(|_| auto::POST_FACTS)?;
        auto::check_installed(&a.packages, &installed)?;
        if res.changes.iter().any(|c| auto::is_data_package(&c.name))
            || a.packages.iter().any(|p| auto::is_data_package(&p.source))
        {
            return Err(auto::POST_DATA_PACKAGE);
        }
        Ok(())
    }
}

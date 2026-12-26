// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Stage 2 in the executor: the procedures it stores for a person to run
//! and never applies ("hand-offs").
//!
//! V1 runs in two parts. The fences come first and refuse as before: the
//! form, the host, the configuration's hash, the protection level, the
//! refused and allowed paths, executable targets, the protected units,
//! the unit and health-check allow lists, script steps, the operations
//! not built yet, holds, expiry and a plan id seen before. A procedure
//! that passes every fence is then measured for whether pezate can roll
//! it back: a file outside the snapshot, the boot configuration, a boot
//! part, a package not installed yet, the `btrfs` program, snapper's
//! permission. Every finding is collected, none stops the measuring. With
//! none, the procedure waits for approval as before. With any, it is a
//! hand-off: stored with its reasons ([`pezate_ipc::hand_off::REASONS`]),
//! the executor's own codes that led to them and, for gate 1's boot
//! findings, each code's fixed detail ([`crate::boot::hand_off_detail_ok`]),
//! in a list of its own
//! and of its own type, which the paths that approve, run or roll back
//! never search. A hand-off has no [`crate::State`] and no way to get one.
//!
//! The planner cannot ask for a stage: `submit` has no field for it, and
//! the executor alone measures.

use pezate_ipc::hand_off::{self as ho, CauseDetail, HandOffState, NewPackage};
use pezate_plan_model::{self as plan, PackageAction, Procedure, Step};
use serde::{Deserialize, Serialize};

use crate::{no, Refused};

/// A stored hand-off. Saved with the executor's state, in its own list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HandOff {
    pub(crate) plan_id: String,
    /// Measured by the executor on the bytes received.
    pub(crate) plan_hash: String,
    /// The procedure, the exact bytes received.
    pub(crate) plan: String,
    pub(crate) state: HandOffState,
    /// Codes of [`ho::REASONS`]; never empty.
    pub(crate) reasons: Vec<String>,
    /// The executor's own codes that led to the reasons.
    pub(crate) causes: Vec<String>,
    /// The fixed details of some causes ([`crate::boot::hand_off_detail_ok`]),
    /// each pair once. Absent when there is none, so a hand-off without
    /// one is saved as before.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) details: Vec<CauseDetail>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) outside_scope: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(crate) new_packages: Vec<NewPackage>,
    /// The sha256 (`sha256:<hex>`) of the configuration the executor had
    /// loaded when it stored it, given with it so that `pezate hand-off`
    /// writes its file steps out only under the same allow lists. Absent
    /// in a state of version 2, and when the executor was given none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) config_sha256: Option<String>,
    /// When the executor stored it, from its clock.
    pub(crate) stored_at: String,
    /// The procedure's `expires_at`.
    pub(crate) expires_at: String,
    /// How many times `hand_off` handed it out.
    #[serde(default, skip_serializing_if = "crate::is_zero")]
    pub(crate) fetched: u32,
    /// When it was last handed out, from the executor's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) last_fetched_at: Option<String>,
}

impl HandOff {
    /// The checks [`crate::Executor::restore`] makes on a saved hand-off:
    /// reasons from the closed list, each detail from the closed list of
    /// its cause and that cause among the causes, once, the bytes a
    /// procedure whose id and hash are those saved.
    pub(crate) fn check(&self) -> Result<(), Refused> {
        let reasons_ok = !self.reasons.is_empty()
            && self
                .reasons
                .iter()
                .all(|r| ho::REASONS.contains(&r.as_str()));
        if !reasons_ok {
            return Err(no("bad_state"));
        }
        let details_ok = self.details.iter().enumerate().all(|(i, d)| {
            crate::boot::hand_off_detail_ok(&d.cause, &d.detail)
                && self.causes.contains(&d.cause)
                && !self.details[..i].contains(d)
        });
        if !details_ok {
            return Err(no("bad_state"));
        }
        if !self.config_sha256.as_deref().is_none_or(plan::is_sha256) {
            return Err(no("bad_state"));
        }
        let proc = plan::parse(self.plan.as_bytes()).map_err(|_| no("bad_state"))?;
        if proc.plan_id != self.plan_id
            || plan::hash_bytes(self.plan.as_bytes()) != self.plan_hash
            || proc.expires_at != self.expires_at
        {
            return Err(no("bad_state"));
        }
        Ok(())
    }

    /// Stored and not past its expiry at `now`.
    pub(crate) fn live(&self, now: &str) -> bool {
        self.state == HandOffState::Stored && now < self.expires_at.as_str()
    }
}

/// What V1 measured on a procedure that passed the fences.
#[derive(Debug, Default)]
pub(crate) struct Measured {
    pub(crate) reasons: Vec<&'static str>,
    pub(crate) causes: Vec<&'static str>,
    /// `(cause, detail)`, each pair once, only those of
    /// [`crate::boot::hand_off_detail_ok`].
    pub(crate) details: Vec<(&'static str, &'static str)>,
    pub(crate) outside_scope: Vec<String>,
    pub(crate) new_packages: Vec<NewPackage>,
}

impl Measured {
    /// Note one finding: its reason and the executor's code, each once.
    pub(crate) fn add(&mut self, reason: &'static str, cause: &'static str) {
        if !self.reasons.contains(&reason) {
            self.reasons.push(reason);
        }
        if !self.causes.contains(&cause) {
            self.causes.push(cause);
        }
    }

    /// Note one finding with its fixed detail ([`Measured::add`]). The
    /// detail is kept only when it is of the closed list of its cause
    /// ([`crate::boot::hand_off_detail_ok`]); the finding is noted
    /// either way.
    pub(crate) fn add_with_detail(
        &mut self,
        reason: &'static str,
        cause: &'static str,
        detail: &'static str,
    ) {
        self.add(reason, cause);
        let pair = (cause, detail);
        if crate::boot::hand_off_detail_ok(cause, detail) && !self.details.contains(&pair) {
            self.details.push(pair);
        }
    }

    /// The details as saved, in the order found.
    pub(crate) fn saved_details(&self) -> Vec<CauseDetail> {
        self.details
            .iter()
            .map(|(c, d)| CauseDetail {
                cause: (*c).to_string(),
                detail: (*d).to_string(),
            })
            .collect()
    }

    /// A place outside the restore scope, once.
    pub(crate) fn outside(&mut self, place: &str) {
        if !self.outside_scope.iter().any(|p| p == place) {
            self.outside_scope.push(place.to_string());
        }
    }

    /// The reasons in the order of [`ho::REASONS`].
    pub(crate) fn sorted_reasons(&self) -> Vec<String> {
        ho::REASONS
            .iter()
            .filter(|r| self.reasons.contains(r))
            .map(|r| (*r).to_string())
            .collect()
    }
}

/// Every value of `proc` that the files written for a person would hold,
/// and the values `m` measured: each must pass
/// [`ho::is_header_value`] before the hand-off is stored.
pub(crate) fn values_ok(proc: &Procedure, m: &Measured) -> bool {
    let mut values: Vec<&str> = vec![
        &proc.plan_id,
        &proc.host_id,
        &proc.created_at,
        &proc.expires_at,
    ];
    for s in &proc.steps {
        match s {
            Step::Package(p) => {
                values.push(&p.name);
                if !p.from.is_empty() {
                    values.push(&p.from);
                }
                match (&p.action, &p.to) {
                    (PackageAction::Upgrade, Some(to)) => values.push(to),
                    // An upgrade without its target cannot be written.
                    (PackageAction::Upgrade, None) => return false,
                    _ => {}
                }
            }
            Step::File(f) => {
                values.push(&f.path);
                if let Some(h) = &f.before_sha256 {
                    values.push(h);
                }
            }
            Step::Unit(u) => values.push(&u.name),
            _ => {}
        }
    }
    values.extend(m.outside_scope.iter().map(String::as_str));
    for (c, d) in &m.details {
        if !crate::boot::hand_off_detail_ok(c, d) {
            return false;
        }
        values.push(c);
        values.push(d);
    }
    for p in &m.new_packages {
        values.push(&p.name);
        values.push(&p.version);
    }
    values.into_iter().all(ho::is_header_value)
}

/// The executor's state saved with an older version, read as the
/// current one. Version 1 (before hand-offs) gets no hand-off. Version 2
/// (before `executor_cannot_write` and each hand-off's `config_sha256`)
/// has the same shape and is read as it is: its hand-offs have no
/// `config_sha256`, so `pezate hand-off` writes out none of their file
/// steps. Version 3 (before the procedure state `superseded`) is read as
/// it is as well: its procedures keep their states, and two waiting with
/// the same package both stay waiting. Nothing else is touched: every other field is read as strictly
/// as ever by [`crate::Executor::restore`], and nothing takes a default
/// that would make a procedure one to apply. A state already of the
/// current version is given back unchanged.
pub(crate) fn upgrade_v1(bytes: &[u8]) -> Result<Vec<u8>, Refused> {
    let mut saved: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| no("bad_state"))?;
    let obj = saved.as_object_mut().ok_or(no("bad_state"))?;
    match obj.get("v").and_then(serde_json::Value::as_u64) {
        Some(1) => {
            if obj.contains_key("hand_offs") {
                return Err(no("bad_state"));
            }
            obj.insert(
                "hand_offs".to_string(),
                serde_json::Value::Array(Vec::new()),
            );
        }
        // Version 3 (before the state `superseded`) has the same shape
        // too: every procedure keeps its state, none is replaced here.
        Some(2 | 3) => {
            if !obj.contains_key("hand_offs") {
                return Err(no("bad_state"));
            }
        }
        Some(v) if v == u64::from(crate::STATE_VERSION) => return Ok(bytes.to_vec()),
        _ => return Err(no("bad_state_version")),
    }
    obj.insert(
        "v".to_string(),
        serde_json::Value::from(crate::STATE_VERSION),
    );
    serde_json::to_vec(&saved).map_err(|_| no("serialize"))
}

/// Whether the new content of every file step of `proc` may be handed to
/// a person ([`ho::is_hand_off_content`]), checked before the hand-off is
/// stored.
pub(crate) fn content_ok(proc: &Procedure) -> bool {
    proc.steps.iter().all(|s| match s {
        Step::File(f) => ho::is_hand_off_content(&f.content),
        _ => true,
    })
}

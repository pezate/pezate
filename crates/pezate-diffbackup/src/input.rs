// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The executor's files for the plan, in `<input_dir>/<plan_id>/`, owned
//! by the executor's user, each read once without following a link and
//! size-capped, none trusted:
//!
//! - `procedure.json`, `stage1.json`, `stage1.sig`: checked the way the
//!   hold helper checks them (the approvers' keys of now, the plan hash,
//!   the host, `not_after` by root's clock); the record must name the
//!   `diff-backup` backend (`wrong_backend`), the SHA-256 of
//!   [`crate::NOTICE`] (`notice_mismatch`) and as many packages as the
//!   resolution changes (`cover_mismatch`);
//! - `resolution.json`: the dependency resolution the approver was shown,
//!   bound by the record's `txn_hash`.
//!
//! Then every upgrade step's name must be in the resolution. A failure is
//! `input_mismatch` with a fixed detail; nothing is copied.

use std::collections::BTreeSet;
use std::path::Path;

use pezate_approval::record::{self, Stage1};
use pezate_plan_input::Resolution;
use pezate_plan_model::{self as plan, PackageAction, Procedure, Step};
use pezate_rollback_host::bootfiles::ReadError;

use crate::{Fail, Options};

/// Largest host id file: 32 hex digits and a newline.
const MAX_HOST_ID: usize = 33;
/// Largest resolution file.
pub const MAX_RESOLUTION: usize = 1024 * 1024;

/// The checked input.
#[derive(Debug, Clone)]
pub struct Approved {
    /// The procedure.
    pub proc: Procedure,
    /// The stage-1 record.
    pub first: Stage1,
    /// SHA-256 of its raw bytes (hex).
    pub stage1_sha256: String,
    /// The plan hash.
    pub plan_hash: String,
    /// The host id.
    pub host_id: String,
    /// The resolution, bound by `txn_hash`.
    pub resolution: Resolution,
    /// The record's `txn_hash`.
    pub txn_hash: String,
}

fn bad(d: &'static str) -> Fail {
    Fail::with("input_mismatch", d)
}

fn read(path: &Path, owner: u32, max: usize) -> Result<Vec<u8>, Fail> {
    match pezate_plan_input::read_abs(path, owner, max) {
        Ok(Some(b)) => Ok(b),
        Ok(None) => Err(bad("input_missing")),
        Err(ReadError::TooLarge) => Err(bad("input_too_large")),
        Err(_) => Err(bad("input_unreadable")),
    }
}

/// Check the input of `plan_id`. `exec_uid` owns the input files.
pub fn check(o: &Options, plan_id: &str, exec_uid: u32, now: u64) -> Result<Approved, Fail> {
    let cfg = match pezate_rollback_host::config_file::load(
        &o.config_dir,
        &o.config_name,
        o.config_owner,
        o.config_group,
    ) {
        Ok(c) => c,
        Err(e) if e.code == "not_found" => {
            pezate_config::parse(b"").map_err(|e| Fail::with("config_invalid", e.code))?
        }
        Err(e) => return Err(Fail::with("config_invalid", e.code)),
    };
    let host_id = match pezate_plan_input::read_abs(&o.host_id_file, o.config_owner, MAX_HOST_ID) {
        Ok(Some(b)) => {
            pezate_plan_model::host_id::parse(&b).ok_or(Fail::with("host_id_missing", "invalid"))?
        }
        Ok(None) => return Err(Fail::with("host_id_missing", "missing")),
        Err(_) => return Err(Fail::with("host_id_missing", "unreadable")),
    };
    let dir = o.input_dir.join(plan_id);
    let p_raw = read(&dir.join("procedure.json"), exec_uid, plan::MAX_BYTES)?;
    let s1_raw = read(&dir.join("stage1.json"), exec_uid, record::MAX_RECORD)?;
    let s1_sig = read(
        &dir.join("stage1.sig"),
        exec_uid,
        pezate_approval::MAX_SIGNATURE,
    )?;
    let r_raw = read(&dir.join("resolution.json"), exec_uid, MAX_RESOLUTION)?;
    let keys =
        pezate_plan_input::signers::read(&o.config_dir, &cfg.approval.signers, o.config_owner)
            .map_err(|_| bad("signers_unreadable"))?;
    pezate_approval::verify(&keys, &s1_raw, &s1_sig).map_err(|_| bad("signature_invalid"))?;
    let first = record::parse_stage1(&s1_raw).map_err(|_| bad("record_invalid"))?;
    if first.plan_id != plan_id {
        return Err(bad("wrong_plan"));
    }
    // Approved for this method, with this helper's sentence shown.
    if first.restore_backend != record::RestoreBackend::DiffBackup {
        return Err(bad("wrong_backend"));
    }
    let Some(cover) = first.diff_backup.clone() else {
        return Err(bad("wrong_backend"));
    };
    // The text approved: the notice, with the risk sentence when the
    // record says a snapshot method was available.
    if cover.notice_sha256 != pezate_plan_input::diff::notice_sha256_for(cover.snapshot_available) {
        return Err(bad("notice_mismatch"));
    }
    let proc = plan::parse(&p_raw).map_err(|_| bad("plan_invalid"))?;
    plan::validate(
        &proc,
        &plan::Context {
            format: pezate_pkgver::Format::Deb,
        },
    )
    .map_err(|_| bad("plan_invalid"))?;
    let plan_hash = plan::hash(&proc).map_err(|_| bad("plan_invalid"))?;
    if first.plan_hash != plan_hash
        || proc.plan_id != plan_id
        || first.not_after != proc.expires_at
        || first.inventory_hash != proc.inventory_hash
    {
        return Err(bad("plan_hash_mismatch"));
    }
    if first.host_id != host_id || proc.host_id != host_id {
        return Err(bad("wrong_host"));
    }
    let not_after =
        pezate_rollback::state::parse_utc(&first.not_after).ok_or(bad("record_invalid"))?;
    let now_i = i64::try_from(now).map_err(|_| Fail::new("clock_invalid"))?;
    if now_i >= not_after {
        return Err(bad("approval_expired"));
    }
    let resolution: Resolution =
        serde_json::from_slice(&r_raw).map_err(|_| bad("resolution_invalid"))?;
    let txn = pezate_plan_input::txn_hash(&resolution).map_err(|_| bad("resolution_invalid"))?;
    let Some(signed_txn) = first.txn_hash.clone() else {
        return Err(bad("txn_hash_missing"));
    };
    if txn != signed_txn {
        return Err(bad("txn_hash_mismatch"));
    }
    // The packages the person was told the copy holds.
    if usize::try_from(cover.packages).ok() != Some(resolution.changes.len()) {
        return Err(bad("cover_mismatch"));
    }
    // Every upgrade step is in the resolution.
    let names: BTreeSet<&str> = resolution.changes.iter().map(|c| c.name.as_str()).collect();
    let mut upgrades = 0usize;
    for s in &proc.steps {
        if let Step::Package(p) = s {
            if p.action == PackageAction::Upgrade {
                upgrades += 1;
                if !names.contains(p.name.as_str()) {
                    return Err(bad("step_not_in_resolution"));
                }
            }
        }
    }
    if upgrades == 0 {
        return Err(bad("no_upgrade_steps"));
    }
    Ok(Approved {
        stage1_sha256: pezate_apt_index::sha256_hex(&s1_raw),
        proc,
        first,
        plan_hash,
        host_id,
        resolution,
        txn_hash: txn,
    })
}

// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The anchor: what setup recorded about the volume group that holds
//! the root LV. The helper acts only while this record and what the
//! LVM tools report now agree. It holds UUIDs and no names; names are
//! read from the tools each time and only shown.

use serde::{Deserialize, Serialize};

use crate::codes::{LVM_ANCHOR_MISMATCH, LVM_DUPLICATE_PV};
use crate::names::is_lvm_uuid;
use crate::report::{PvRow, VgRow};

/// Format name of the anchor file.
pub const ANCHOR_FORMAT: &str = "pezate-lvm-anchor/1";
/// Largest anchor file read, in bytes.
pub const MAX_ANCHOR_BYTES: usize = 4096;
/// Most physical volumes a supported volume group has.
pub const MAX_PVS: usize = 8;

/// The UUIDs of the three state volumes, which a restore never touches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StateLvs {
    /// The LV mounted at the executor's state directory.
    pub exec: String,
    /// The LV mounted at the audit log directory.
    pub log: String,
    /// The LV mounted at the root helper's directory.
    pub runner: String,
}

/// The anchor file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Anchor {
    /// [`ANCHOR_FORMAT`].
    pub format: String,
    /// UUID of the volume group.
    pub vg_uuid: String,
    /// UUIDs of its physical volumes, 1 to [`MAX_PVS`].
    pub pv_uuids: Vec<String>,
    /// UUID of the LV mounted as `/`.
    pub root_lv_uuid: String,
    /// UUIDs of the state volumes.
    pub state_lvs: StateLvs,
    /// When setup wrote the record, seconds since the epoch.
    pub written_at: u64,
}

/// Why an anchor was refused, or does not match the reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnchorError {
    /// More than [`MAX_ANCHOR_BYTES`].
    TooLarge,
    /// Not the JSON object of this format.
    Malformed,
    /// A value of an unexpected form, or a UUID used twice.
    BadValue,
    /// The reports show another volume group, more than one, none, or
    /// another set of physical volumes.
    Mismatch,
    /// A recorded PV UUID shows in two rows of the report.
    DuplicatePv,
}

impl AnchorError {
    /// The helper's code.
    pub fn code(self) -> &'static str {
        match self {
            AnchorError::DuplicatePv => LVM_DUPLICATE_PV,
            _ => LVM_ANCHOR_MISMATCH,
        }
    }
}

impl Anchor {
    /// Checks the forms: the format name, well-formed UUIDs, 1 to
    /// [`MAX_PVS`] physical volumes, and no UUID in two places.
    pub fn validate(&self) -> Result<(), AnchorError> {
        let lvs = [
            &self.root_lv_uuid,
            &self.state_lvs.exec,
            &self.state_lvs.log,
            &self.state_lvs.runner,
        ];
        let mut all: Vec<&String> = lvs.into_iter().chain(&self.pv_uuids).collect();
        all.push(&self.vg_uuid);
        let ok = self.format == ANCHOR_FORMAT
            && (1..=MAX_PVS).contains(&self.pv_uuids.len())
            && all.iter().all(|u| is_lvm_uuid(u));
        all.sort_unstable();
        if !ok || all.windows(2).any(|w| w[0] == w[1]) {
            return Err(AnchorError::BadValue);
        }
        Ok(())
    }

    /// Is `uuid` one of the three state volumes.
    pub fn is_state_lv(&self, uuid: &str) -> bool {
        [
            &self.state_lvs.exec,
            &self.state_lvs.log,
            &self.state_lvs.runner,
        ]
        .into_iter()
        .any(|u| u == uuid)
    }

    /// Compares the anchor with the `vgs` and `pvs` reports of a run
    /// restricted to the recorded devices, and gives the row of the
    /// volume group. The reports must show exactly one volume group,
    /// the recorded one, and exactly the recorded physical volumes, all
    /// in that group. The tools exit 0 with an empty report when the
    /// devices hold nothing, so this decides on the rows alone.
    pub fn check<'a>(&self, vgs: &'a [VgRow], pvs: &[PvRow]) -> Result<&'a VgRow, AnchorError> {
        let mut seen: Vec<&str> = pvs.iter().map(|p| p.uuid.as_str()).collect();
        seen.sort_unstable();
        if seen
            .windows(2)
            .any(|w| w[0] == w[1] && self.pv_uuids.iter().any(|u| u == w[0]))
        {
            return Err(AnchorError::DuplicatePv);
        }
        let [vg] = vgs else {
            return Err(AnchorError::Mismatch);
        };
        let mut want: Vec<&str> = self.pv_uuids.iter().map(String::as_str).collect();
        want.sort_unstable();
        if vg.uuid != self.vg_uuid || seen != want || pvs.iter().any(|p| p.vg_uuid != vg.uuid) {
            return Err(AnchorError::Mismatch);
        }
        Ok(vg)
    }

    /// The bytes of the anchor file.
    pub fn to_bytes(&self) -> Result<Vec<u8>, AnchorError> {
        self.validate()?;
        let mut out = serde_json::to_vec(self).map_err(|_| AnchorError::Malformed)?;
        out.push(b'\n');
        if out.len() > MAX_ANCHOR_BYTES {
            return Err(AnchorError::TooLarge);
        }
        Ok(out)
    }
}

/// Reads the bytes of the anchor file. Only JSON objects with every key
/// present are taken; a structure written as an array is refused.
pub fn parse_anchor(bytes: &[u8]) -> Result<Anchor, AnchorError> {
    if bytes.len() > MAX_ANCHOR_BYTES {
        return Err(AnchorError::TooLarge);
    }
    let anchor: Anchor = serde_json::from_slice(bytes).map_err(|_| AnchorError::Malformed)?;
    if !crate::same_json(&anchor, bytes) {
        return Err(AnchorError::Malformed);
    }
    anchor.validate()?;
    Ok(anchor)
}

#[cfg(test)]
#[path = "anchor_tests.rs"]
mod tests;

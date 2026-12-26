// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The udev record of a block device (`/run/udev/data/b<major>:<minor>`),
//! read for one thing: is this device an LVM physical volume, and with
//! which UUID.
//!
//! The record is lines of a letter, a colon and a value; the properties
//! are the `E:` lines, `KEY=VALUE`. A physical volume has
//! `ID_FS_TYPE=LVM2_member` and its UUID, in the form the reports
//! print, in `ID_FS_UUID` (seen on Ubuntu 24.04). The helper uses this
//! only to choose which devices the LVM tools may look at, and to see a
//! UUID that shows on two devices before any tool runs; it does not
//! read LVM metadata itself.

use crate::names::is_lvm_uuid;
use crate::report::DevNo;

/// Largest udev record read, in bytes.
pub const MAX_UDEV_RECORD: usize = 64 * 1024;

/// Why a udev record was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdevError {
    /// More than [`MAX_UDEV_RECORD`].
    TooLarge,
    /// Not UTF-8 text, or a NUL byte.
    NotText,
    /// `ID_FS_TYPE` or `ID_FS_UUID` appears twice.
    Repeated,
    /// A physical volume without a well-formed UUID.
    BadUuid,
}

/// Why the devices of the recorded PVs could not be named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PvLookupError {
    /// A wanted UUID shows on two devices: a copied disk. The code is
    /// [`crate::codes::LVM_DUPLICATE_PV`].
    Duplicate,
    /// A wanted UUID shows on no device. The code is
    /// [`crate::codes::LVM_ANCHOR_MISMATCH`].
    Missing,
}

impl PvLookupError {
    /// The helper's code.
    pub fn code(self) -> &'static str {
        match self {
            PvLookupError::Duplicate => crate::codes::LVM_DUPLICATE_PV,
            PvLookupError::Missing => crate::codes::LVM_ANCHOR_MISMATCH,
        }
    }
}

/// The UUID of the physical volume this record describes, or `None`
/// when the device is not one.
pub fn pv_uuid_in_record(bytes: &[u8]) -> Result<Option<String>, UdevError> {
    if bytes.len() > MAX_UDEV_RECORD {
        return Err(UdevError::TooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| UdevError::NotText)?;
    if text.contains('\0') {
        return Err(UdevError::NotText);
    }
    let mut fs_type = None;
    let mut fs_uuid = None;
    for line in text.lines() {
        let Some((key, value)) = line.strip_prefix("E:").and_then(|p| p.split_once('=')) else {
            continue;
        };
        let slot = match key {
            "ID_FS_TYPE" => &mut fs_type,
            "ID_FS_UUID" => &mut fs_uuid,
            _ => continue,
        };
        if slot.replace(value).is_some() {
            return Err(UdevError::Repeated);
        }
    }
    if fs_type != Some("LVM2_member") {
        return Ok(None);
    }
    match fs_uuid {
        Some(u) if is_lvm_uuid(u) => Ok(Some(u.to_owned())),
        _ => Err(UdevError::BadUuid),
    }
}

/// A decimal number without sign or leading zero.
fn dev_part(s: &str) -> Option<u32> {
    let ok = !s.is_empty()
        && s.len() <= 10
        && s.bytes().all(|c| c.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    ok.then(|| s.parse().ok()).flatten()
}

/// Reads `<major>:<minor>`, as in mountinfo and under `/sys/dev/block`.
pub fn parse_dev_no(s: &str) -> Option<DevNo> {
    let (major, minor) = s.split_once(':')?;
    Some(DevNo {
        major: dev_part(major)?,
        minor: dev_part(minor)?,
    })
}

/// Reads the file name of a block device's udev record,
/// `b<major>:<minor>`.
pub fn parse_udev_block_name(name: &str) -> Option<DevNo> {
    parse_dev_no(name.strip_prefix('b')?)
}

/// The devices that carry the wanted PV UUIDs, in the order wanted,
/// from the pairs the caller read out of the udev records. A UUID on
/// two devices, or on none, is an error; pairs with other UUIDs are
/// other people's disks and are passed over.
pub fn devices_of_pvs(
    wanted: &[String],
    seen: &[(DevNo, String)],
) -> Result<Vec<DevNo>, PvLookupError> {
    wanted
        .iter()
        .map(|uuid| {
            let mut found = seen.iter().filter(|(_, u)| u == uuid).map(|(d, _)| *d);
            let first = found.next().ok_or(PvLookupError::Missing)?;
            match found.next() {
                None => Ok(first),
                Some(_) => Err(PvLookupError::Duplicate),
            }
        })
        .collect()
}

#[cfg(test)]
#[path = "udev_tests.rs"]
mod tests;

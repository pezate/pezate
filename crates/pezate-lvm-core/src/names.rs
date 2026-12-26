// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! Names and UUIDs of volume groups and logical volumes, as lvm(8)
//! "VALID NAMES" and the reports give them.
//!
//! A name is checked right before it goes into an argv; an LV is always
//! found by UUID, never by name, and a device-mapper name is never split
//! at its hyphens.

/// Longest name accepted. Shorter than any limit of the tools; a name
/// is one path component under `/dev`.
pub const MAX_NAME: usize = 127;

/// Strings an LV name may not contain (lvm(8), reserved names).
const RESERVED_PARTS: &[&str] = &[
    "_cdata", "_cmeta", "_corig", "_iorig", "_mimage", "_mlog", "_pmspare", "_rimage", "_rmeta",
    "_tdata", "_tmeta", "_vdata", "_vorigin", "_wcorig",
];

/// Prefix of the snapshots this backend makes. Only for display: the
/// owner of a snapshot is decided by the UUID in the ledger.
pub const SNAPSHOT_PREFIX: &str = "pezate_snap_";

/// Is `s` built from the characters lvm(8) allows in VG and LV names
/// (`a-z A-Z 0-9 + _ . -`), not starting with a hyphen, and not `.` or
/// `..`. True for the names of internal LVs too.
pub fn is_lvm_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_NAME
        && !s.starts_with('-')
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'_' | b'.' | b'-'))
}

/// Is `s` a name a user-visible LV can have: [`is_lvm_name`] and none
/// of the reserved names and strings of lvm(8).
pub fn is_lv_name(s: &str) -> bool {
    is_lvm_name(s)
        && s != "snapshot"
        && s != "pvmove"
        && !RESERVED_PARTS.iter().any(|p| s.contains(p))
}

/// Is `s` a UUID as the reports print it: 32 letters and digits in
/// groups of 6-4-4-4-4-4-6 joined by hyphens.
pub fn is_lvm_uuid(s: &str) -> bool {
    const GROUPS: [usize; 7] = [6, 4, 4, 4, 4, 4, 6];
    let mut parts = s.split('-');
    for len in GROUPS {
        match parts.next() {
            Some(p) if p.len() == len && p.bytes().all(|c| c.is_ascii_alphanumeric()) => {}
            _ => return false,
        }
    }
    parts.next().is_none()
}

/// The 32 characters of a report UUID in the report form with hyphens,
/// or `None` if `compact` is not 32 letters and digits.
fn dashed_uuid(compact: &str) -> Option<String> {
    if compact.len() != 32 || !compact.bytes().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let mut out = String::with_capacity(38);
    let mut at = 0;
    for (i, len) in [6usize, 4, 4, 4, 4, 4, 6].into_iter().enumerate() {
        if i > 0 {
            out.push('-');
        }
        out.push_str(compact.get(at..at + len)?);
        at += len;
    }
    Some(out)
}

/// The name in a report's `lv_name` or `origin` field without the
/// brackets the tools put around LVs made for internal use (a snapshot
/// that waits to merge or is merging is such an LV), and whether there
/// were brackets. `None` for a lone or misplaced bracket.
pub fn strip_hidden(field: &str) -> Option<(&str, bool)> {
    let (name, hidden) = match field.strip_prefix('[') {
        Some(rest) => (rest.strip_suffix(']')?, true),
        None => (field, false),
    };
    if name.contains(['[', ']']) {
        return None;
    }
    Some((name, hidden))
}

/// The name of a new snapshot: the prefix and eight lowercase hex
/// digits from four random bytes the caller drew.
pub fn snapshot_name(random: [u8; 4]) -> String {
    format!("{SNAPSHOT_PREFIX}{:08x}", u32::from_be_bytes(random))
}

/// Is `s` a name [`snapshot_name`] gives.
pub fn is_snapshot_name(s: &str) -> bool {
    s.strip_prefix(SNAPSHOT_PREFIX).is_some_and(|h| {
        h.len() == 8
            && h.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

/// Which device of an LV a device-mapper UUID names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmLayer {
    /// The LV itself.
    Top,
    /// The `-real` device under an origin.
    Real,
    /// The `-cow` device of a snapshot.
    Cow,
}

/// The device-mapper UUID of an LVM device, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DmUuid {
    /// UUID of the volume group, in the report form.
    pub vg_uuid: String,
    /// UUID of the logical volume, in the report form.
    pub lv_uuid: String,
    /// Which device of the LV this is.
    pub layer: DmLayer,
}

/// Reads the content of `/sys/dev/block/<major>:<minor>/dm/uuid`:
/// `LVM-`, the VG UUID and the LV UUID (32 characters each, without
/// hyphens), and for the inner devices `-real` or `-cow`. One trailing
/// newline is allowed. Anything else, a longer or shorter string or
/// another suffix, is `None`: the prefix alone proves nothing.
pub fn parse_dm_uuid(text: &str) -> Option<DmUuid> {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let rest = text.strip_prefix("LVM-")?;
    if !rest.is_ascii() || rest.len() < 64 {
        return None;
    }
    let (ids, suffix) = rest.split_at(64);
    let layer = match suffix {
        "" => DmLayer::Top,
        "-real" => DmLayer::Real,
        "-cow" => DmLayer::Cow,
        _ => return None,
    };
    let (vg, lv) = ids.split_at(32);
    Some(DmUuid {
        vg_uuid: dashed_uuid(vg)?,
        lv_uuid: dashed_uuid(lv)?,
        layer,
    })
}

#[cfg(test)]
#[path = "names_tests.rs"]
mod tests;

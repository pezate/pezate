// SPDX-License-Identifier: Apache-2.0
// Copyright The pezate Authors

//! The JSON reports of `lvs`, `vgs` and `pvs` (lvmreport(7),
//! `--reportformat json`), read with bounds.
//!
//! The helper asks for exactly the fields below, in bytes without a
//! suffix (`--units b --nosuffix`), with hidden LVs (`-a`). Every value
//! in such a report is a string, numbers included. A report that is too
//! large, is not the one object lvmreport(7) shows, lacks a field, has
//! a field that was not asked for or a value of an unexpected form is
//! refused as a whole: the caller ends with
//! [`crate::codes::LVM_REPORT_INVALID`] and changes nothing.
//!
//! An empty report is valid. The tools exit 0 with no rows when the
//! devices they were told to look at hold no volume group, so the
//! caller decides on the rows, never on the exit status.

use serde::Deserialize;

use crate::attr::{LvAttr, Shape};
use crate::names::{is_lvm_name, is_lvm_uuid, strip_hidden};

/// Largest report read, in bytes.
pub const MAX_REPORT_BYTES: usize = 1024 * 1024;
/// Most rows accepted in one report.
pub const MAX_ROWS: usize = 1024;
/// Longest device path accepted in `pv_name`.
pub const MAX_PV_NAME: usize = 255;

/// The fields asked of `lvs`, in order.
pub const LVS_FIELDS: &[&str] = &[
    "lv_uuid",
    "lv_name",
    "vg_name",
    "vg_uuid",
    "lv_attr",
    "lv_size",
    "origin",
    "origin_uuid",
    "snap_percent",
    "lv_kernel_major",
    "lv_kernel_minor",
    "lv_snapshot_invalid",
    "lv_merging",
    "lv_merge_failed",
    "lv_role",
    "lv_layout",
];
/// The fields asked of `vgs`, in order.
pub const VGS_FIELDS: &[&str] = &["vg_uuid", "vg_name", "vg_free", "vg_size", "vg_extent_size"];
/// The fields asked of `pvs`, in order.
pub const PVS_FIELDS: &[&str] = &["pv_uuid", "pv_name", "vg_uuid"];

/// Why a report was refused. Never carries text from the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportError {
    /// More than [`MAX_REPORT_BYTES`].
    TooLarge,
    /// Not JSON, not the one report object, a missing or unknown field,
    /// a repeated field, or a value that is not a string.
    Malformed,
    /// More than [`MAX_ROWS`] rows.
    TooManyRows,
    /// The named field has a value of an unexpected form.
    BadValue(&'static str),
    /// Two rows carry the same UUID.
    DuplicateUuid,
}

impl ReportError {
    /// The helper's code for every refusal of a report.
    pub fn code(self) -> &'static str {
        crate::codes::LVM_REPORT_INVALID
    }
}

/// A value the tools print as empty, as a word, or as `unknown` when
/// they could not tell (for example for an LV that is not a snapshot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flag {
    /// Empty: not set.
    No,
    /// The word: set.
    Yes,
    /// `unknown`.
    Unknown,
}

/// A device number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevNo {
    /// Major number.
    pub major: u32,
    /// Minor number.
    pub minor: u32,
}

/// One row of `lvs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LvRow {
    /// `lv_uuid`.
    pub uuid: String,
    /// `lv_name` without the brackets of a hidden LV.
    pub name: String,
    /// `lv_name` had brackets: an LV made for internal use, such as a
    /// snapshot that waits to merge or is merging.
    pub hidden: bool,
    /// `vg_name`. For display and for an argv; the volume group is
    /// identified by [`LvRow::vg_uuid`].
    pub vg_name: String,
    /// `vg_uuid` of the volume group the LV is in.
    pub vg_uuid: String,
    /// `lv_attr`.
    pub attr: LvAttr,
    /// `lv_size` in bytes.
    pub size: u64,
    /// `origin` without brackets, for a snapshot.
    pub origin: Option<String>,
    /// `origin_uuid`, for a snapshot.
    pub origin_uuid: Option<String>,
    /// `snap_percent` in hundredths of a percent; `None` when empty
    /// (not a snapshot, or not active).
    pub snap_percent: Option<u32>,
    /// `lv_kernel_major` and `lv_kernel_minor`; `None` when the LV is
    /// not active (the tools print `-1`).
    pub kernel_dev: Option<DevNo>,
    /// `lv_snapshot_invalid`.
    pub snapshot_invalid: Flag,
    /// `lv_merging` is `merging`. Set on a snapshot that waits to merge
    /// or is merging, and on its origin.
    pub merging: bool,
    /// `lv_merge_failed`.
    pub merge_failed: Flag,
    /// `lv_role`, split at the commas.
    pub roles: Vec<String>,
    /// `lv_layout`, split at the commas. A plain LV, an origin of
    /// thick snapshots and a thick snapshot were all recorded with the
    /// one word `linear`.
    pub layout: Vec<String>,
}

/// The only `lv_layout` this backend takes a root LV with.
pub const ROOT_LAYOUT: &str = "linear";

/// Why an LV is not taken as the root LV of this backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootRefusal {
    /// A thin volume.
    Thin,
    /// Hidden, not a plain LV or an origin of thick snapshots, or laid
    /// out as anything but the one word [`ROOT_LAYOUT`]: striped,
    /// mirrored, RAID, cached and every word this crate does not know.
    LayoutUnsupported,
}

impl RootRefusal {
    /// The helper's code.
    pub fn code(self) -> &'static str {
        match self {
            RootRefusal::Thin => crate::codes::LVM_ROOT_THIN,
            RootRefusal::LayoutUnsupported => crate::codes::LVM_ROOT_LAYOUT_UNSUPPORTED,
        }
    }
}

impl LvRow {
    /// The snapshot is invalid: bit 5 of `lv_attr` says so, or the
    /// field does.
    pub fn is_invalid(&self) -> bool {
        self.attr.is_invalid() || self.snapshot_invalid == Flag::Yes
    }

    /// May this LV be the root LV of this backend. Asked when the
    /// backend is set up and again before every snapshot is taken: its
    /// attributes show a plain LV or an origin of thick snapshots, and
    /// its `lv_layout` is exactly [`ROOT_LAYOUT`]. Everything else is
    /// refused, also what a later LVM may call by a new word.
    pub fn root_supported(&self) -> Result<(), RootRefusal> {
        let thin = self.attr.shape() == Shape::Thin || self.layout.iter().any(|w| w == "thin");
        if thin {
            return Err(RootRefusal::Thin);
        }
        let linear = self.layout.len() == 1 && self.layout[0] == ROOT_LAYOUT;
        if self.hidden || self.attr.shape() != Shape::Thick || !linear {
            return Err(RootRefusal::LayoutUnsupported);
        }
        Ok(())
    }

    /// A failed merge shows: bit 5 of `lv_attr` says so, or the field
    /// does. A snapshot that overflowed after its merge was requested
    /// shows as invalid instead; this is only counted when it appears.
    pub fn merge_failed(&self) -> bool {
        self.attr.merge_failed() || self.merge_failed == Flag::Yes
    }
}

/// One row of `vgs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VgRow {
    /// `vg_uuid`.
    pub uuid: String,
    /// `vg_name`.
    pub vg_name: String,
    /// `vg_free` in bytes.
    pub free: u64,
    /// `vg_size` in bytes.
    pub size: u64,
    /// `vg_extent_size` in bytes, never 0.
    pub extent_size: u64,
}

/// One row of `pvs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PvRow {
    /// `pv_uuid`.
    pub uuid: String,
    /// `pv_name`, a device path under `/dev/`.
    pub name: String,
    /// `vg_uuid` of the volume group the PV belongs to.
    pub vg_uuid: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LvDoc {
    report: Vec<LvSection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LvSection {
    lv: Vec<RawLv>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLv {
    lv_uuid: String,
    lv_name: String,
    vg_name: String,
    vg_uuid: String,
    lv_attr: String,
    lv_size: String,
    origin: String,
    origin_uuid: String,
    snap_percent: String,
    lv_kernel_major: String,
    lv_kernel_minor: String,
    lv_snapshot_invalid: String,
    lv_merging: String,
    lv_merge_failed: String,
    lv_role: String,
    lv_layout: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VgDoc {
    report: Vec<VgSection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VgSection {
    vg: Vec<RawVg>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVg {
    vg_uuid: String,
    vg_name: String,
    vg_free: String,
    vg_size: String,
    vg_extent_size: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PvDoc {
    report: Vec<PvSection>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PvSection {
    pv: Vec<RawPv>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPv {
    pv_uuid: String,
    pv_name: String,
    vg_uuid: String,
}

/// Is `bytes` exactly the document lvmreport(7) shows: one object with
/// the key `report`, holding one object with the key `section`, holding
/// objects whose values are all strings, one per field asked. The
/// typed read that follows also refuses a repeated or unknown key.
fn shape_ok(bytes: &[u8], section: &str, fields: usize) -> bool {
    use serde_json::Value;
    let Ok(Value::Object(doc)) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    let Some(Value::Array(sections)) = doc.get("report").filter(|_| doc.len() == 1) else {
        return false;
    };
    let [Value::Object(one)] = sections.as_slice() else {
        return false;
    };
    let Some(Value::Array(rows)) = one.get(section).filter(|_| one.len() == 1) else {
        return false;
    };
    rows.iter().all(|row| {
        row.as_object()
            .is_some_and(|r| r.len() == fields && r.values().all(Value::is_string))
    })
}

/// The rows of the one section of a report, after the bounds.
fn rows<'a, D, S, R>(
    bytes: &'a [u8],
    section: &str,
    fields: usize,
    sections: impl FnOnce(D) -> Vec<S>,
    rows: impl FnOnce(S) -> Vec<R>,
) -> Result<Vec<R>, ReportError>
where
    D: Deserialize<'a>,
{
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(ReportError::TooLarge);
    }
    if !shape_ok(bytes, section, fields) {
        return Err(ReportError::Malformed);
    }
    let doc: D = serde_json::from_slice(bytes).map_err(|_| ReportError::Malformed)?;
    let mut sections = sections(doc);
    let section = match (sections.pop(), sections.is_empty()) {
        (Some(s), true) => s,
        _ => return Err(ReportError::Malformed),
    };
    let rows = rows(section);
    if rows.len() > MAX_ROWS {
        return Err(ReportError::TooManyRows);
    }
    Ok(rows)
}

/// A whole number of bytes or a count: decimal digits only, no sign, no
/// leading zero, within `u64`.
fn number(s: &str, field: &'static str) -> Result<u64, ReportError> {
    let ok = !s.is_empty()
        && s.len() <= 20
        && s.bytes().all(|c| c.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if !ok {
        return Err(ReportError::BadValue(field));
    }
    s.parse().map_err(|_| ReportError::BadValue(field))
}

/// A percentage as the tools print it, `0.00` to `100.00` with two
/// decimals, in hundredths. Read as text, never as a float.
pub fn percent_hundredths(s: &str) -> Option<u32> {
    let (whole, frac) = s.split_once('.')?;
    let digits = |p: &str| p.bytes().all(|c| c.is_ascii_digit());
    if whole.is_empty() || whole.len() > 3 || frac.len() != 2 || !digits(whole) || !digits(frac) {
        return None;
    }
    if whole.len() > 1 && whole.starts_with('0') {
        return None;
    }
    let v = whole.parse::<u32>().ok()? * 100 + frac.parse::<u32>().ok()?;
    (v <= 10_000).then_some(v)
}

fn uuid(s: String, field: &'static str) -> Result<String, ReportError> {
    if is_lvm_uuid(&s) {
        Ok(s)
    } else {
        Err(ReportError::BadValue(field))
    }
}

/// A name field: brackets off, then the characters of lvm(8).
fn name(s: &str, field: &'static str) -> Result<(String, bool), ReportError> {
    match strip_hidden(s) {
        Some((n, hidden)) if is_lvm_name(n) => Ok((n.to_owned(), hidden)),
        _ => Err(ReportError::BadValue(field)),
    }
}

fn flag(s: &str, word: &str, field: &'static str) -> Result<Flag, ReportError> {
    match s {
        "" => Ok(Flag::No),
        "unknown" => Ok(Flag::Unknown),
        w if w == word => Ok(Flag::Yes),
        _ => Err(ReportError::BadValue(field)),
    }
}

fn kernel_dev(major: &str, minor: &str) -> Result<Option<DevNo>, ReportError> {
    if major == "-1" && minor == "-1" {
        return Ok(None);
    }
    let part = |s: &str, field| {
        number(s, field).and_then(|n| u32::try_from(n).map_err(|_| ReportError::BadValue(field)))
    };
    Ok(Some(DevNo {
        major: part(major, "lv_kernel_major")?,
        minor: part(minor, "lv_kernel_minor")?,
    }))
}

/// A list of words with commas between them: `lv_role`, `lv_layout`.
/// Lowercase letters, digits and, inside a word, underscores.
fn words(s: &str, field: &'static str) -> Result<Vec<String>, ReportError> {
    if s.is_empty() {
        return Ok(Vec::new());
    }
    if s.len() > 256 {
        return Err(ReportError::BadValue(field));
    }
    s.split(',')
        .map(|r| {
            let ok = !r.is_empty()
                && r.len() <= 32
                && !r.starts_with('_')
                && !r.ends_with('_')
                && r.bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_');
            ok.then(|| r.to_owned()).ok_or(ReportError::BadValue(field))
        })
        .collect()
}

fn lv_row(raw: RawLv) -> Result<LvRow, ReportError> {
    let (name, hidden) = name(&raw.lv_name, "lv_name")?;
    if !is_lvm_name(&raw.vg_name) {
        return Err(ReportError::BadValue("vg_name"));
    }
    let origin = match raw.origin.as_str() {
        "" => None,
        o => Some(self::name(o, "origin")?.0),
    };
    let origin_uuid = match raw.origin_uuid.is_empty() {
        true => None,
        false => Some(uuid(raw.origin_uuid, "origin_uuid")?),
    };
    let snap_percent = match raw.snap_percent.as_str() {
        "" => None,
        p => Some(percent_hundredths(p).ok_or(ReportError::BadValue("snap_percent"))?),
    };
    let merging = match raw.lv_merging.as_str() {
        "" => false,
        "merging" => true,
        _ => return Err(ReportError::BadValue("lv_merging")),
    };
    // The word the tools print for a failed merge was never recorded:
    // any word but `unknown` counts as set, the side that stops.
    let merge_failed = match raw.lv_merge_failed.as_str() {
        "" => Flag::No,
        "unknown" => Flag::Unknown,
        w if w.len() <= 32 && w.bytes().all(|c| c.is_ascii_lowercase() || c == b' ') => Flag::Yes,
        _ => return Err(ReportError::BadValue("lv_merge_failed")),
    };
    Ok(LvRow {
        uuid: uuid(raw.lv_uuid, "lv_uuid")?,
        name,
        hidden,
        vg_name: raw.vg_name,
        vg_uuid: uuid(raw.vg_uuid, "vg_uuid")?,
        attr: LvAttr::parse(&raw.lv_attr).map_err(|_| ReportError::BadValue("lv_attr"))?,
        size: number(&raw.lv_size, "lv_size")?,
        origin,
        origin_uuid,
        snap_percent,
        kernel_dev: kernel_dev(&raw.lv_kernel_major, &raw.lv_kernel_minor)?,
        snapshot_invalid: flag(
            &raw.lv_snapshot_invalid,
            "snapshot invalid",
            "lv_snapshot_invalid",
        )?,
        merging,
        merge_failed,
        roles: words(&raw.lv_role, "lv_role")?,
        layout: words(&raw.lv_layout, "lv_layout")?,
    })
}

fn no_duplicates(mut uuids: Vec<&str>) -> Result<(), ReportError> {
    uuids.sort_unstable();
    if uuids.windows(2).any(|w| w[0] == w[1]) {
        return Err(ReportError::DuplicateUuid);
    }
    Ok(())
}

/// Reads the output of `lvs -a --reportformat json --units b --nosuffix
/// -o` [`LVS_FIELDS`]. No two rows carry the same UUID.
pub fn parse_lvs(bytes: &[u8]) -> Result<Vec<LvRow>, ReportError> {
    let raw = rows(
        bytes,
        "lv",
        LVS_FIELDS.len(),
        |d: LvDoc| d.report,
        |s: LvSection| s.lv,
    )?;
    let out = raw.into_iter().map(lv_row).collect::<Result<Vec<_>, _>>()?;
    no_duplicates(out.iter().map(|r| r.uuid.as_str()).collect())?;
    Ok(out)
}

/// Reads the output of `vgs --reportformat json --units b --nosuffix
/// -o` [`VGS_FIELDS`]. No two rows carry the same UUID.
pub fn parse_vgs(bytes: &[u8]) -> Result<Vec<VgRow>, ReportError> {
    let raw = rows(
        bytes,
        "vg",
        VGS_FIELDS.len(),
        |d: VgDoc| d.report,
        |s: VgSection| s.vg,
    )?;
    let out = raw
        .into_iter()
        .map(|r| {
            let row = VgRow {
                uuid: uuid(r.vg_uuid, "vg_uuid")?,
                vg_name: r.vg_name,
                free: number(&r.vg_free, "vg_free")?,
                size: number(&r.vg_size, "vg_size")?,
                extent_size: number(&r.vg_extent_size, "vg_extent_size")?,
            };
            if !is_lvm_name(&row.vg_name) {
                return Err(ReportError::BadValue("vg_name"));
            }
            if row.extent_size == 0 {
                return Err(ReportError::BadValue("vg_extent_size"));
            }
            if row.free > row.size {
                return Err(ReportError::BadValue("vg_free"));
            }
            Ok(row)
        })
        .collect::<Result<Vec<_>, _>>()?;
    no_duplicates(out.iter().map(|r| r.uuid.as_str()).collect())?;
    Ok(out)
}

/// Is `s` a device path the helper may pass on: absolute under `/dev/`,
/// plain characters, no empty, `.` or `..` component.
pub fn is_device_path(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("/dev/") else {
        return false;
    };
    s.len() <= MAX_PV_NAME
        && rest.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part.bytes().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b':' | b'+' | b'-')
                })
        })
}

/// Reads the output of `pvs --reportformat json -o` [`PVS_FIELDS`].
/// Rows may repeat a UUID: a copied disk shows that way, and the caller
/// refuses it by name ([`crate::anchor::Anchor::check`]).
pub fn parse_pvs(bytes: &[u8]) -> Result<Vec<PvRow>, ReportError> {
    let raw = rows(
        bytes,
        "pv",
        PVS_FIELDS.len(),
        |d: PvDoc| d.report,
        |s: PvSection| s.pv,
    )?;
    raw.into_iter()
        .map(|r| {
            if !is_device_path(&r.pv_name) {
                return Err(ReportError::BadValue("pv_name"));
            }
            Ok(PvRow {
                uuid: uuid(r.pv_uuid, "pv_uuid")?,
                name: r.pv_name,
                vg_uuid: uuid(r.vg_uuid, "vg_uuid")?,
            })
        })
        .collect()
}

/// The row with this UUID.
pub fn lv_by_uuid<'a>(rows: &'a [LvRow], uuid: &str) -> Option<&'a LvRow> {
    rows.iter().find(|r| r.uuid == uuid)
}

/// The row whose active device has this number, if exactly one does.
/// This is how the LV mounted as `/` is found: by the device number of
/// the mount, never by taking a device-mapper name apart. While a
/// snapshot merges it shares the number of its origin, so hidden rows
/// are not looked at.
pub fn lv_by_kernel_dev(rows: &[LvRow], dev: DevNo) -> Option<&LvRow> {
    let mut found = rows
        .iter()
        .filter(|r| !r.hidden && r.kernel_dev == Some(dev));
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// The snapshots (bit 1 `s` or `S`) whose origin has this UUID.
pub fn snapshots_of<'a>(rows: &'a [LvRow], origin_uuid: &str) -> Vec<&'a LvRow> {
    rows.iter()
        .filter(|r| r.attr.is_snapshot() && r.origin_uuid.as_deref() == Some(origin_uuid))
        .collect()
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
